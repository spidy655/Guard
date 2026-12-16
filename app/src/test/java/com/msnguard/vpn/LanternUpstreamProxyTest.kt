package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LanternUpstreamProxyTest {
    private fun v(host: String, port: Int = 1080, user: String = "", pass: String = "") =
        LanternUpstreamProxy.validate(host, port, user, pass)

    @Test
    fun acceptsLocalSocksAddress() {
        assertNull(v("127.0.0.1", 1080))
        assertNull(v("  proxy.local  ", 65535))
        assertNull(v("::1", 1080))
    }

    @Test
    fun rejectsBadHostAndPort() {
        assertNotNull(v(""))
        assertNotNull(v("127.0.0.1:1080"))
        assertNotNull(v("999.1.1.1"))
        assertNotNull(v("bad_host!", 1080))
        assertNotNull(v("127.0.0.1", 0))
        assertNotNull(v("127.0.0.1", 65536))
    }

    @Test
    fun rejectsOversizedCredentials() {
        val long = "x".repeat(LanternUpstreamProxy.MAX_CREDENTIAL_BYTES + 1)
        assertNotNull(v("127.0.0.1", 1080, user = long))
        assertNotNull(v("127.0.0.1", 1080, pass = long))
        assertNull(v("127.0.0.1", 1080, user = "u", pass = "p"))
    }

    @Test
    fun toStringNeverShowsCredentials() {
        val secret = "hunter2-secret"
        val p = LanternUpstreamProxy(
            enabled = true,
            type = LanternUpstreamProxy.Type.SOCKS5,
            host = "127.0.0.1",
            port = 1080,
            username = "alice",
            password = secret,
        )
        val text = p.toString()
        assertFalse(text.contains(secret))
        assertFalse(text.contains("alice"))
        assertTrue(text.contains("auth=set"))
        assertFalse(p.summary().contains(secret))
        assertFalse(p.summary().contains("alice"))
    }

    @Test
    fun disabledSummaryIsOff() {
        assertEquals("Off", LanternUpstreamProxy(enabled = false).summary())
    }
}
