package com.msnguard.vpn

import android.content.Context
import org.json.JSONObject

/**
 * The optional upstream proxy that carries Lantern's connections to its servers.
 *
 * It is typically a local SOCKS5 listener that another VPN app exposes, such as
 * 127.0.0.1:1080. When it is enabled, the Lantern sidecar sends every server
 * connection through it. The MSN-GUARD TUN still carries the device's traffic:
 * Android TUN → Hev → Lantern's local SOCKS → upstream proxy → Lantern server.
 *
 * Android allows only one VpnService at a time, so this does not run a second
 * VPN. It works only with a proxy that is reachable as a normal SOCKS or HTTP
 * endpoint.
 */
data class LanternUpstreamProxy(
    val enabled: Boolean = false,
    val type: Type = Type.SOCKS5,
    val host: String = DEFAULT_HOST,
    val port: Int = DEFAULT_PORT,
    val username: String = "",
    val password: String = "",
) {
    enum class Type(val wire: String, val label: String) {
        /** SOCKS5 with optional username/password (RFC 1928 / RFC 1929). */
        SOCKS5("socks5", "SOCKS5"),

        /** HTTP proxy via CONNECT. TCP only, so UDP-based Lantern transports cannot use it. */
        HTTP("http", "HTTP CONNECT"),
    }

    val hasCredentials: Boolean get() = username.isNotEmpty() || password.isNotEmpty()

    /** Null when the settings are usable. Otherwise a message with no credential values in it. */
    fun validationError(): String? = validate(host, port, username, password)

    /** The body the sidecar expects under "upstream" in /connect. Only sent when enabled. */
    fun toWireJson(): JSONObject {
        val json = JSONObject()
            .put("type", type.wire)
            .put("host", host.trim())
            .put("port", port)
        if (username.isNotEmpty()) json.put("username", username)
        if (password.isNotEmpty()) json.put("password", password)
        return json
    }

    /** Short text for the settings row. It never includes credentials. */
    fun summary(): String = when {
        !enabled -> "Off"
        else -> "${type.label} ${host.trim()}:$port" + if (hasCredentials) " · auth" else ""
    }

    /** Never prints credentials, so a stray log line cannot leak them. */
    override fun toString(): String =
        "LanternUpstreamProxy(enabled=$enabled, type=${type.wire}, port=$port, auth=${if (hasCredentials) "set" else "none"})"

    companion object {
        const val DEFAULT_HOST = "127.0.0.1"
        const val DEFAULT_PORT = 1080
        const val MAX_CREDENTIAL_BYTES = 255

        private val ipv4 = Regex("""^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$""")
        private val hostLabel = Regex("""^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$""")
        private val ipv6Chars = Regex("""^[0-9A-Fa-f:.]+$""")

        /**
         * Checks the settings the way the sidecar does, so mistakes show up in the UI
         * before a connect and not as a sidecar error. Returns null when valid.
         */
        fun validate(host: String, port: Int, username: String, password: String): String? {
            val trimmed = host.trim()
            when {
                trimmed.isEmpty() -> return "Enter the proxy address (for example 127.0.0.1)."
                trimmed.contains(':') -> {
                    // A single colon is host:port pasted into the host box. Two or more is IPv6.
                    if (trimmed.count { it == ':' } < 2 || !ipv6Chars.matches(trimmed)) {
                        return "Put the port in the Port field, not in the address."
                    }
                }
                ipv4.matches(trimmed) -> Unit
                trimmed.length > 253 -> return "The host name is too long."
                // A numeric last label is never a host name, so a malformed IPv4 such as
                // 999.1.1.1 is rejected here rather than passed on as a host name.
                trimmed.split('.').any { !hostLabel.matches(it) } ||
                    trimmed.substringAfterLast('.').all { it.isDigit() } ->
                    return "Enter a valid host name or IP address."
            }
            if (port !in 1..65535) return "The port must be between 1 and 65535."
            if (username.toByteArray(Charsets.UTF_8).size > MAX_CREDENTIAL_BYTES) {
                return "The username is too long."
            }
            if (password.toByteArray(Charsets.UTF_8).size > MAX_CREDENTIAL_BYTES) {
                return "The password is too long."
            }
            return null
        }
    }
}

/**
 * Persists the upstream proxy. Host, port, type, and the enabled flag go in a
 * private preferences file. The username and password are stored encrypted
 * through [SecureStore], and they are not included in settings backups.
 */
object LanternUpstreamProxyStore {
    private const val PREFS = "lantern_upstream_proxy"
    private const val KEY_ENABLED = "enabled"
    private const val KEY_TYPE = "type"
    private const val KEY_HOST = "host"
    private const val KEY_PORT = "port"
    private const val SECRET_USERNAME = "lantern_upstream_username"
    private const val SECRET_PASSWORD = "lantern_upstream_password"

    fun load(context: Context): LanternUpstreamProxy {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val type = prefs.getString(KEY_TYPE, null)
            ?.let { wire -> LanternUpstreamProxy.Type.entries.firstOrNull { it.wire == wire } }
            ?: LanternUpstreamProxy.Type.SOCKS5
        return LanternUpstreamProxy(
            enabled = prefs.getBoolean(KEY_ENABLED, false),
            type = type,
            host = prefs.getString(KEY_HOST, LanternUpstreamProxy.DEFAULT_HOST)
                ?: LanternUpstreamProxy.DEFAULT_HOST,
            port = prefs.getInt(KEY_PORT, LanternUpstreamProxy.DEFAULT_PORT),
            username = SecureStore.getSecret(context, SECRET_USERNAME),
            password = SecureStore.getSecret(context, SECRET_PASSWORD),
        )
    }

    fun save(context: Context, value: LanternUpstreamProxy) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean(KEY_ENABLED, value.enabled)
            .putString(KEY_TYPE, value.type.wire)
            .putString(KEY_HOST, value.host.trim())
            .putInt(KEY_PORT, value.port)
            .apply()
        SecureStore.putSecret(context, SECRET_USERNAME, value.username)
        SecureStore.putSecret(context, SECRET_PASSWORD, value.password)
    }
}
