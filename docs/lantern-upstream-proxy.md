# Lantern upstream proxy

Status (Actions run 49920421134, commit c6a1276):

- Go sidecar, Radiance patch, and overlay tests: passed in `build-android.sh`.
- Kotlin compile and release unit tests: passed.
- Test APK `app-arm64-v8a-release.apk`: 87,149,875 bytes (about 83 MiB),
  package `com.msnguard.vpn.lantern`, `liblantern.so` present. Signature verified.
- Signing: CI has no release keystore secrets, so this APK is signed with the
  **debug key**. It is installable for testing and is not the release key.
- Size detail: `liblantern.so` is 82.7 MB uncompressed, the largest native library.
  Installed size will be larger than the download, because the libraries are extracted.
- On a device: not tested. No end-to-end run through a real upstream proxy yet.

## What it does

When enabled, Lantern's connections to Lantern servers are dialled through a
SOCKS5 (or, optionally, HTTP CONNECT) proxy that the user runs, for example a
local proxy exposed by another VPN app at `127.0.0.1:1080`.

Return path on the device:

    Android TUN (owned by MSN-GUARD) -> Hev -> Radiance loopback SOCKS
      -> Lantern server outbound --detour--> upstream proxy -> Lantern server

## Design

- **No second VpnService.** Android allows one VPN at a time. The upstream
  proxy is a plain outbound inside the Lantern sidecar.
- **Only Lantern server outbounds use it.** `core/lanternbridge/radiance-patch/`
  adds one call to Radiance's `buildOptions`. The overlay in
  `core/lanternbridge/radiance-overlay/vpn/upstream_proxy.go` sets
  `DialerOptions.Detour` on each Lantern server outbound to the upstream
  outbound. The upstream outbound has no detour of its own. Direct, block, dns,
  selector, urltest, fallback, hedge, banditprobe, mutable*, and proxyless
  outbounds are left alone.
- **Fails closed.** If the patch hits an existing detour, an unknown server
  type, or a reserved tag, `buildOptions` returns an error and the connect stops.
  Nothing falls back to direct. If the upstream proxy is down, the Lantern
  connection errors and the app shows the error.
- **Loop avoidance.** The app's own UID is excluded from its TUN, so the sidecar's
  upstream sockets do not re-enter the tunnel. The sidecar rejects an upstream
  that is the same IP literal and port as its own SOCKS listener. Known limit: a
  host name that resolves to that listener is not caught, so use an IP literal.
- **Off means unchanged.** With the feature disabled the `upstream` field is
  omitted and the sidecar clears any previous upstream. Behaviour matches the
  pre-feature Lantern path.

## Settings and secrets

- Type (SOCKS5 default, or HTTP CONNECT), address, port, optional username and
  password. Validation runs in the UI and again in the sidecar.
- Host, port, type, and the enabled flag live in preferences. Username and
  password are stored encrypted in `SecureStore` and are never logged. `toString`
  of both the Kotlin model and the Go config redacts credentials.

## Packaging

- Application ID `com.msnguard.vpn.lantern`. This lets the build install beside
  the official `com.msnguard.vpn`. The Kotlin namespace is unchanged.
- The Radiance source is fetched and patched at build time by
  `core/lanternbridge/build-android.sh` (pinned commit `0c920c73b969`). It is
  not committed.
- The sidecar is packaged as `liblantern.so` (a PIE executable) with legacy
  packaging, the same approach as Aether.

## Tests

- Go: `core/lanternbridge/upstream_test.go` (config validation, redaction, set and
  clear). `core/lanternbridge/radiance-overlay/vpn/upstream_proxy_test.go`
  (routing of server outbounds, fail-closed cases, reserved tags). Both run in
  `build-android.sh`.
- Kotlin: `app/src/test/java/com/msnguard/vpn/LanternUpstreamProxyTest.kt`
  (validation, redaction, summary). Runs with `testReleaseUnitTest`.
- Not yet covered by automated tests: a live end-to-end run through a real
  upstream proxy, and teardown/reconnect on a device.
