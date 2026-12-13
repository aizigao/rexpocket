package me.leaver.rexpocket.core

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okio.ByteString
import okio.ByteString.Companion.toByteString
import kotlinx.coroutines.flow.filterIsInstance
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

/** The terminal stream against a real Rex: a snapshot of the pane, then its output as it comes. */
class TerminalStreamTest {
    @Test
    fun aFilteredConnectionReopensWithAFreshTicket() {
        MockWebServer().use { server ->
            val handshakes = java.util.concurrent.LinkedBlockingQueue<ByteString>()
            for (word in listOf("first output", "second output")) {
                val payload = java.io.ByteArrayOutputStream().apply {
                    write(1)
                    java.util.zip.GZIPOutputStream(this).use { it.write(word.encodeToByteArray()) }
                }.toByteArray()
                server.enqueue(MockResponse().addHeader("X-Rexcap-Fresh", "1")
                    .addHeader("X-Rexcap-Encoding", "gzip-frame-v1").withWebSocketUpgrade(
                    object : WebSocketListener() {
                        override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                            handshakes.add(bytes)
                            webSocket.send(ByteArray(32).also { it[0] = 0x81.toByte() }.toByteString())
                            webSocket.send(payload.toByteString())
                            webSocket.close(1000, "reopen")
                        }
                    },
                ))
            }
            val tickets = AtomicInteger()
            val stream = TerminalStream(Endpoint(server.hostName, server.port, plaintext = true), { RexClient.defaultHttp() }, dataSaver = { true }) {
                Base64.getUrlEncoder().encodeToString(ByteArray(16) { tickets.incrementAndGet().toByte() })
            }
            try {
                val output = runBlocking {
                    withTimeout(5_000) { stream.feeds().filterIsInstance<TerminalFeed.Output>().take(2).toList() }
                }
                assertEquals(listOf("first output", "second output"), output.map { it.bytes.decodeToString() })
                assertEquals(listOf(1.toByte(), 1.toByte()), handshakes.map { it[0] })
                repeat(2) { assertEquals("3", server.takeRequest().getHeader("X-Rexcap-Fresh")) }
            } finally {
                stream.close()
            }
        }
    }

    @Test
    fun theStreamStartsWithASnapshotAndThenCarriesOutput() {
        val endpoint = Endpoint(
            System.getenv("REX_TEST_HOST")?.takeIf { it.isNotBlank() } ?: "127.0.0.1",
            System.getenv("REX_TEST_PORT")?.toIntOrNull() ?: 7297,
            plaintext = true,
        )
        assumeTrue("rex on ${endpoint.host}:${endpoint.port}", portOpen(endpoint.host, endpoint.port))
        runBlocking {
            val control = RexClient()
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            var sessionId: String? = null
            try {
                control.connect(endpoint)
                control.call("session.bootstrap", JSONObject().put("event_scope", "session"))
                val created = control.call(
                    "session.create",
                    JSONObject().put("label", "rexpocket-stream-" + System.currentTimeMillis()).put(
                        "initial_windows",
                        org.json.JSONArray().put(
                            JSONObject().put("layout", JSONObject().put("block", JSONObject().put("flavor", "com.superlogical.terminal.shell"))),
                        ),
                    ),
                )
                sessionId = created.getString("session_id")
                val view = parseView(control.call("session.attach", JSONObject().put("session_id", sessionId)).getJSONObject("view"))
                val block = view.focusedBlock()!!.id

                val stream = TerminalStream(endpoint, { RexClient.defaultHttp() }) {
                    control.call(
                        "data.connect",
                        JSONObject()
                            .put("session_id", sessionId)
                            .put("block_id", block)
                            .put("data_ref_id", "terminal")
                            .put("subprotocol", TerminalStream.PROTOCOL),
                    ).getString("ticket")
                }
                val snapshot = StringBuilder()
                val output = StringBuilder()
                scope.launch {
                    stream.feeds().collect { feed ->
                        when (feed) {
                            is TerminalFeed.Snapshot -> synchronized(snapshot) {
                                // The pieces arrive however the network cuts them, so the magic may be
                                // split across several: the first eight bytes are what say it is a snapshot.
                                if (snapshot.length < 8) {
                                    snapshot.append(feed.bytes.decodeToString(0, minOf(8, feed.bytes.size)))
                                }
                            }
                            is TerminalFeed.Output -> synchronized(output) { output.append(feed.bytes.decodeToString()) }
                        }
                    }
                }
                withTimeout(10_000) {
                    while (synchronized(snapshot) { snapshot.isEmpty() }) delay(50)
                }
                assertTrue("stream did not start with GHOSTSNP: $snapshot", snapshot.toString().startsWith("GHOSTSNP"))

                val token = "stream-ok-" + System.nanoTime()
                control.call(
                    "com.superlogical.terminal.write",
                    JSONObject().put("session_id", sessionId).put("block_id", block)
                        .put("args", JSONObject().put("data", "printf '$token\\n'\n")),
                )
                withTimeout(10_000) {
                    while (!synchronized(output) { output.contains(token) }) delay(50)
                }
            } finally {
                sessionId?.let {
                    runCatching {
                        control.call("session.attach", JSONObject().put("session_id", it))
                        control.call("session.destroy", JSONObject().put("session_id", it))
                    }
                }
                control.close()
                scope.cancel()
            }
        }
    }

    /**
     * A connection that failed leaves its own close behind. The next connection must not take that
     * close for its own, or every reconnect cancels the one after it and the pane never shows.
     */
    @Test
    fun aFailedConnectionDoesNotEndTheNextOne() {
        val endpoint = Endpoint(
            System.getenv("REX_TEST_HOST")?.takeIf { it.isNotBlank() } ?: "127.0.0.1",
            System.getenv("REX_TEST_PORT")?.toIntOrNull() ?: 7297,
            plaintext = true,
        )
        assumeTrue("rex on ${endpoint.host}:${endpoint.port}", portOpen(endpoint.host, endpoint.port))
        runBlocking {
            val control = RexClient()
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            var sessionId: String? = null
            try {
                control.connect(endpoint)
                control.call("session.bootstrap", JSONObject().put("event_scope", "session"))
                val created = control.call(
                    "session.create",
                    JSONObject().put("label", "rexpocket-stale-" + System.currentTimeMillis()).put(
                        "initial_windows",
                        org.json.JSONArray().put(
                            JSONObject().put("layout", JSONObject().put("block", JSONObject().put("flavor", "com.superlogical.terminal.shell"))),
                        ),
                    ),
                )
                sessionId = created.getString("session_id")
                val view = parseView(control.call("session.attach", JSONObject().put("session_id", sessionId)).getJSONObject("view"))
                val block = view.focusedBlock()!!.id

                val tickets = AtomicInteger()
                val drops = AtomicInteger()
                val trace: (String) -> Unit = {
                    if (it.startsWith("stream dropped") || it.startsWith("stream failed")) drops.incrementAndGet()
                }
                val stream = TerminalStream(endpoint, { RexClient.defaultHttp() }, trace) {
                    // The first ticket is one Rex never issued, so that connection is refused.
                    if (tickets.getAndIncrement() == 0) {
                        Base64.getUrlEncoder().encodeToString(ByteArray(16) { 7 })
                    } else {
                        control.call(
                            "data.connect",
                            JSONObject()
                                .put("session_id", sessionId)
                                .put("block_id", block)
                                .put("data_ref_id", "terminal")
                                .put("subprotocol", TerminalStream.PROTOCOL),
                        ).getString("ticket")
                    }
                }
                val output = StringBuilder()
                scope.launch {
                    stream.feeds().collect { feed ->
                        if (feed is TerminalFeed.Output) synchronized(output) { output.append(feed.bytes.decodeToString()) }
                    }
                }
                withTimeout(10_000) { while (tickets.get() < 2) delay(50) }
                delay(1_500)
                val token = "stale-ok-" + System.nanoTime()
                control.call(
                    "com.superlogical.terminal.write",
                    JSONObject().put("session_id", sessionId).put("block_id", block)
                        .put("args", JSONObject().put("data", "printf '$token\\n'\n")),
                )
                withTimeout(10_000) {
                    while (!synchronized(output) { output.contains(token) }) delay(50)
                }
                assertEquals("the stream kept reconnecting", 0, drops.get())
                assertEquals("tickets asked for", 2, tickets.get())
                stream.close()
            } finally {
                sessionId?.let {
                    runCatching {
                        control.call("session.attach", JSONObject().put("session_id", it))
                        control.call("session.destroy", JSONObject().put("session_id", it))
                    }
                }
                control.close()
                scope.cancel()
            }
        }
    }

    private fun portOpen(host: String, port: Int): Boolean = try {
        Socket().use { it.connect(InetSocketAddress(host, port), 800); true }
    } catch (_: Exception) {
        false
    }
}
