package com.msnguard.vpn

import android.content.Context
import android.util.Log
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Public Lantern transport, run as a separate Android PIE executable.
 *
 * Radiance is built with its novpn tag and exposes a loopback-only mixed
 * HTTP/SOCKS listener. This app remains the only owner of Android VpnService and
 * the device TUN. The shared Hev engine forwards that TUN to the local SOCKS
 * listener. Radiance runs as a separate process because Psiphon's gomobile AAR
 * already owns libgojni.so and go.Seq classes.
 *
 * Optional upstream proxy: when [LanternUpstreamProxyStore] has it enabled, the
 * sidecar sends every Lantern server connection through it. The user's proxy
 * (for example another VPN's local SOCKS on 127.0.0.1:1080) is the only way out.
 * There is no fallback to a direct connection.
 */
object LanternEngine {
    const val SOCKS_PORT = 1831
    private const val TAG = "LanternEngine"
    private const val CONNECT_TIMEOUT_SECONDS = 180L
    private const val CONTROL_READY_TIMEOUT_MS = 10_000L
    private const val UPSTREAM_PROBE_TIMEOUT_MS = 2_000

    private val running = AtomicBoolean(false)
    private val generation = AtomicLong(0L)
    private val generationLock = Any()
    private val processLock = Any()

    @Volatile private var stopRequested = false
    @Volatile private var process: Process? = null
    @Volatile private var logThread: Thread? = null
    @Volatile private var stopThread: Thread? = null
    @Volatile private var controlToken = ""
    @Volatile private var controlSocketPath = ""
    @Volatile private var lastError = ""

    private fun binary(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, "liblantern.so")

    private fun newControlToken(): String {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    /** Clear the previous stop latch before a fresh connection attempt. */
    fun armForStart(): Long = synchronized(generationLock) {
        stopRequested = false
        running.set(false)
        lastError = ""
        generation.incrementAndGet()
    }

    /** True only while this exact start attempt still owns the engine. */
    fun isCurrent(attempt: Long): Boolean =
        generation.get() == attempt && !stopRequested

    /** True while this attempt's own failure or stop cleanup still owns the engine. */
    fun isStoppingAttempt(attempt: Long): Boolean =
        generation.get() == attempt + 1L && stopRequested

    /** Blocking connect. Call only from MsnGuardVpnService's worker thread. */
    fun connect(context: Context, attempt: Long): Boolean = try {
        connectInner(context, attempt)
    } catch (error: Throwable) {
        if (!isCurrent(attempt)) return false
        lastError = error.message ?: error.javaClass.simpleName
        ConnectionLog.record("Lantern: connect failed: $lastError")
        Log.e(TAG, "Radiance connect failed", error)
        false
    }

    private fun connectInner(context: Context, attempt: Long): Boolean {
        if (!isCurrent(attempt)) return false

        // Checked before the sidecar starts, so a bad or unreachable upstream
        // proxy fails here with a clear message and no Lantern process runs.
        val upstream = LanternUpstreamProxyStore.load(context)
        if (upstream.enabled) {
            upstream.validationError()?.let { problem ->
                lastError = "Upstream proxy settings are invalid: $problem"
                ConnectionLog.record("Lantern: $lastError")
                return false
            }
            if (!probeUpstream(upstream)) {
                lastError = "Upstream proxy ${upstream.host.trim()}:${upstream.port} is not accepting connections. " +
                    "Start the other VPN's local proxy, or turn the upstream proxy off."
                ConnectionLog.record("Lantern: $lastError")
                return false
            }
            ConnectionLog.record("Lantern: routing Lantern server connections through ${upstream.type.label} ${upstream.host.trim()}:${upstream.port}")
        }

        if (!startProcess(context, attempt)) return false
        if (!isCurrent(attempt)) return false
        ConnectionLog.record("Lantern: waiting for public server configuration and auto-selection")
        val body = JSONObject().put("timeout_seconds", CONNECT_TIMEOUT_SECONDS)
        // Sent on every connect. Without the field the sidecar clears any previous
        // upstream, so turning the setting off takes effect on the next connect.
        if (upstream.enabled) body.put("upstream", upstream.toWireJson())
        val response = request(
            method = "POST",
            path = "/connect",
            body = body,
            timeoutMs = 190_000,
        )
        if (!response.optBoolean("ok")) {
            error(response.optString("error").ifBlank { "Radiance could not connect to a public server" })
        }
        if (!isCurrent(attempt)) return false

        running.set(true)
        val deadline = android.os.SystemClock.elapsedRealtime() + 10_000L
        while (android.os.SystemClock.elapsedRealtime() < deadline) {
            if (!isCurrent(attempt)) return false
            if (isRunning && isSocksReady()) {
                lastError = ""
                ConnectionLog.record("Lantern: public server connected; local SOCKS listener is ready")
                return true
            }
            Thread.sleep(150L)
        }
        error("Radiance reported connected but its loopback SOCKS listener did not open")
    }

    /** A TCP connect to the upstream proxy. Its answer does not prove it is a proxy. It catches the common case of nothing listening. */
    private fun probeUpstream(upstream: LanternUpstreamProxy): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(upstream.host.trim(), upstream.port), UPSTREAM_PROBE_TIMEOUT_MS)
        }
        true
    } catch (_: Throwable) {
        false
    }

    private fun startProcess(context: Context, attempt: Long): Boolean {
        val startupOutput = java.util.ArrayDeque<String>()
        awaitPreviousStop()
        synchronized(processLock) {
            if (!isCurrent(attempt)) return false
            if (process?.isAlive == true) return true

            val bin = binary(context)
            if (!bin.exists()) {
                lastError = "Lantern sidecar binary is missing at ${bin.absolutePath}"
                ConnectionLog.record("Lantern: $lastError")
                return false
            }

            val root = File(context.applicationContext.filesDir, "lantern-radiance")
            val data = File(root, "data")
            val logs = File(root, "logs")
            if (!(data.mkdirs() || data.isDirectory) || !(logs.mkdirs() || logs.isDirectory)) {
                lastError = "Could not create Lantern private data/log directories"
                return false
            }

            val token = newControlToken()
            // The control endpoint is a loopback TCP socket on an ephemeral port.
            // The sidecar prints the chosen port on stdout. The bearer token is the
            // per-process capability.
            val controlPath = "127.0.0.1:0"
            val builder = ProcessBuilder(
                bin.absolutePath,
                "--data-dir", data.absolutePath,
                "--log-dir", logs.absolutePath,
                "--socks-address", "127.0.0.1:$SOCKS_PORT",
                "--control-socket", controlPath,
                "--control-token", token,
                "--locale", radianceLocale(context),
            )
            builder.directory(root)
            builder.redirectErrorStream(true)
            builder.environment()["HOME"] = context.filesDir.absolutePath
            // Executed PIEs do not inherit the app's Java native-loader namespace.
            builder.environment()["LD_LIBRARY_PATH"] = context.applicationInfo.nativeLibraryDir

            val started = try {
                builder.start()
            } catch (error: Throwable) {
                lastError = "Could not start Lantern sidecar: ${error.message}"
                ConnectionLog.record("Lantern: $lastError")
                Log.e(TAG, "Sidecar exec failed", error)
                return false
            }

            if (!isCurrent(attempt)) {
                started.destroy()
                runCatching {
                    if (!started.waitFor(3, TimeUnit.SECONDS)) started.destroyForcibly()
                }
                return false
            }
            process = started
            controlToken = token
            controlSocketPath = ""
            running.set(false)

            logThread = Thread({
                try {
                    BufferedReader(InputStreamReader(started.inputStream)).forEachLine { line ->
                        if (line.isNotBlank()) {
                            synchronized(startupOutput) {
                                if (startupOutput.size >= 12) startupOutput.removeFirst()
                                startupOutput.addLast(line.replace(token, "[REDACTED]").take(500))
                            }
                            val portMatch = Regex("LANTERN_CONTROL_PORT=(\\d+)").find(line)
                            if (portMatch != null) {
                                val port = portMatch.groupValues[1].toIntOrNull() ?: 0
                                if (port in 1..65535) {
                                    controlSocketPath = "127.0.0.1:$port"
                                    ConnectionLog.record("Lantern: sidecar control port selected $port")
                                }
                            }
                            val lower = line.lowercase()
                            if (lower.contains("error") || lower.contains("warn")) {
                                if (lower.contains("error")) lastError = line.take(500)
                                ConnectionLog.record("Lantern/Radiance: ${line.take(700)}")
                            }
                        }
                    }
                } catch (_: Exception) {
                }
            }, "lantern-log").apply {
                isDaemon = true
                start()
            }
        }

        val ready = awaitControlReady(attempt)
        if (!ready && isCurrent(attempt) && process?.isAlive != true) {
            logThread?.join(500L)
            val exit = runCatching { process?.exitValue() }.getOrNull()
            lastError = "Lantern sidecar exited (code=$exit) before control ready"
            ConnectionLog.record(lastError)
        }
        return ready
    }

    /**
     * The locale string picks Radiance's direct-path DNS (fa-IR → AliDNS,
     * ru → Yandex, anything else → Quad9). Iran is detected from the SIM or the
     * registered network. SIM-less devices fall back to the Tehran time zone.
     */
    private fun radianceLocale(context: Context): String {
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? android.telephony.TelephonyManager
        val sim = tm?.simCountryIso?.trim()?.uppercase()
        val network = tm?.networkCountryIso?.trim()?.uppercase()
        val inIran = sim == "IR" || network == "IR" ||
            (sim == null && network == null && java.util.TimeZone.getDefault().id == "Asia/Tehran")
        return if (inIran) "fa-IR" else java.util.Locale.getDefault().toLanguageTag()
    }

    private fun awaitControlReady(attempt: Long): Boolean {
        val deadline = android.os.SystemClock.elapsedRealtime() + CONTROL_READY_TIMEOUT_MS
        while (android.os.SystemClock.elapsedRealtime() < deadline) {
            if (!isCurrent(attempt)) return false
            if (process?.isAlive != true) {
                lastError = "Lantern sidecar exited before its control API became ready"
                return false
            }
            // The sidecar binds port 0 and publishes the selected port on stdout.
            // Do not probe before that marker arrives.
            if (controlSocketPath.isBlank()) {
                Thread.sleep(120L)
                continue
            }
            val health = runCatching { request("GET", "/health", timeoutMs = 1500) }
            if (health.getOrNull()?.optBoolean("ok") == true) {
                ConnectionLog.record("Lantern: private sidecar control socket ready")
                return true
            }
            lastError = "Lantern control /health not ready"
            Thread.sleep(120L)
        }
        lastError = "Lantern sidecar control API did not become ready"
        return false
    }

    private fun request(
        method: String,
        path: String,
        body: JSONObject? = null,
        timeoutMs: Int = 700,
    ): JSONObject {
        val token = controlToken
        val socketPath = controlSocketPath
        check(token.isNotBlank() && socketPath.isNotBlank()) {
            "Lantern control socket is unavailable"
        }
        val request = JSONObject()
            .put("method", method)
            .put("path", path)
            .put("token", token)
        if (body != null) request.put("body", body)

        // Loopback TCP only. Android's LocalSocket is not used for this path.
        val port = socketPath.substringAfter(':').toInt()
        return Socket().use { tcp ->
            tcp.soTimeout = timeoutMs
            tcp.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            tcp.outputStream.write((request.toString() + "\n").toByteArray(Charsets.UTF_8))
            tcp.outputStream.flush()
            val response = BufferedReader(InputStreamReader(tcp.inputStream)).readLine()
            check(!response.isNullOrBlank()) { "Lantern sidecar returned an empty control response" }
            JSONObject(response)
        }
    }

    /** Cancel this exact attempt without terminating the sidecar yet. */
    fun cancelConnect(attempt: Long): Boolean = synchronized(generationLock) {
        if (generation.get() != attempt || stopRequested) return@synchronized false
        generation.incrementAndGet()
        stopRequested = true
        running.set(false)
        cancelSidecarConnectLocked()
        true
    }

    /** Invalidate any current attempt. Used by the authoritative service stop path. */
    fun cancelConnect() = synchronized(generationLock) {
        generation.incrementAndGet()
        stopRequested = true
        running.set(false)
        cancelSidecarConnectLocked()
    }

    private fun cancelSidecarConnectLocked() {
        if (process?.isAlive == true) {
            // Cancel ConnectVPN without stopping the SOCKS process yet. The service
            // tears down Hev and the TUN first, then disconnectAsync terminates it.
            runCatching { request("POST", "/cancel", timeoutMs = 300) }
        }
    }

    /**
     * Stop the process off the Android service main thread. Android's native
     * library extraction makes lib*.so executable when legacy packaging is on.
     * This file is executed, never dlopen'd.
     */
    fun disconnectAsync() {
        synchronized(generationLock) {
            if (!stopRequested) {
                generation.incrementAndGet()
                stopRequested = true
                running.set(false)
                cancelSidecarConnectLocked()
            }
            stopProcessLocked()
        }
    }

    /** Stop only if the attempt that requested teardown still owns this generation. */
    fun disconnectAsync(attempt: Long) {
        synchronized(generationLock) {
            if (generation.get() != attempt + 1L || !stopRequested) return
            stopProcessLocked()
        }
    }

    private fun stopProcessLocked() {
        running.set(false)
        synchronized(processLock) {
            val proc = process
            process = null
            controlToken = ""
            controlSocketPath = ""
            if (proc == null) return
            val oldLogThread = logThread
            logThread = null
            runCatching { proc.destroy() }
            val thread = Thread({
                try {
                    if (proc.isAlive && !proc.waitFor(3, TimeUnit.SECONDS)) {
                        proc.destroyForcibly()
                        proc.waitFor(2, TimeUnit.SECONDS)
                    }
                } catch (_: Exception) {
                    try { proc.destroyForcibly() } catch (_: Exception) {}
                }
                try { oldLogThread?.join(500L) } catch (_: Exception) {}
                synchronized(processLock) {
                    if (stopThread === Thread.currentThread()) stopThread = null
                }
            }, "lantern-stop").apply { isDaemon = true }
            stopThread = thread
            thread.start()
        }
    }

    private fun awaitPreviousStop() {
        val pending = stopThread
        if (pending != null && pending.isAlive) {
            pending.join(6_000L)
            check(!pending.isAlive) { "Previous Lantern process is still shutting down" }
        }
    }

    val isRunning: Boolean
        get() {
            if (!running.get() || process?.isAlive != true) return false
            return runCatching {
                request("GET", "/status", timeoutMs = 350)
                    .optString("status")
                    .equals("connected", ignoreCase = true)
            }.getOrDefault(false)
        }

    fun isSocksReady(): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", SOCKS_PORT), 350)
        }
        true
    } catch (_: Throwable) {
        false
    }

    /**
     * Cumulative byte counters from Radiance's connection tracker.
     *
     * NULL on failure, never (0, 0). A zero sample would reset the speed baseline.
     * Callers skip a null sample.
     */
    fun trafficCountersOrNull(): Pair<Long, Long>? = try {
        val json = request("GET", "/traffic", timeoutMs = 1_500)
        json.optLong("tx", 0L) to json.optLong("rx", 0L)
    } catch (_: Throwable) {
        null
    }

    fun errorMessage(): String = lastError.ifBlank {
        runCatching { request("GET", "/status", timeoutMs = 500).optString("error") }
            .getOrNull()
            .orEmpty()
    }

    /** Process-lifetime cleanup hook. */
    fun shutdown() {
        disconnectAsync()
    }
}
