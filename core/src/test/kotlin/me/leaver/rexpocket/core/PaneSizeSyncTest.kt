package me.leaver.rexpocket.core

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/**
 * The resize loop, on virtual time: every wait it takes is a number of milliseconds the test moves
 * past, so the order of a size, a settling window and a call in flight is the order written here.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PaneSizeSyncTest {
    @Test
    fun `only the size still wanted after the viewport settles is sent`() = runTest {
        val sync = PaneSizeSync()
        val sent = mutableListOf<TermSize>()
        val job = launch {
            sync.run(MutableStateFlow(true), canResize = { true }, sendResize = { sent += it })
        }
        runCurrent()
        sync.update(100, 30, 8, 16)
        advanceTimeBy(50)
        // A second change inside the settling window restarts it: the first size is never sent.
        sync.update(90, 24, 8, 16)
        advanceTimeBy(100)
        assertTrue(sent.isEmpty())
        advanceTimeBy(200)
        runCurrent()
        assertEquals(listOf(TermSize(90, 24, 8, 16)), sent)
        job.cancel()
    }

    @Test
    fun `a size that changes while a resize is in flight is sent next`() = runTest {
        val sync = PaneSizeSync()
        val sent = mutableListOf<TermSize>()
        val job = launch {
            sync.run(MutableStateFlow(true), canResize = { true }) { size ->
                sent += size
                // The keyboard opens while the call is on the wire, so the viewport has moved on
                // by the time it returns.
                if (size == TermSize(100, 30, 8, 16)) sync.update(90, 24, 8, 16)
            }
        }
        runCurrent()
        sync.update(100, 30, 8, 16)
        advanceTimeBy(150) // the window the change interrupted runs out with nothing to send
        advanceTimeBy(150) // the window for the change itself runs out: it goes out and changes
        runCurrent()
        advanceTimeBy(150) // the size that arrived mid-call gets its own window
        advanceTimeBy(150)
        runCurrent()
        assertEquals(listOf(TermSize(100, 30, 8, 16), TermSize(90, 24, 8, 16)), sent)
        job.cancel()
    }

    @Test
    fun `a pane the desktop owns keeps the desktop's size`() = runTest {
        val sync = PaneSizeSync()
        val sent = mutableListOf<TermSize>()
        val owned = MutableStateFlow(false)
        val job = launch {
            sync.run(owned, canResize = { owned.value }, sendResize = { sent += it })
        }
        runCurrent()
        sync.update(100, 30, 8, 16)
        advanceTimeBy(1_000)
        runCurrent()
        assertTrue(sent.isEmpty())
        owned.value = true
        advanceTimeBy(500)
        runCurrent()
        assertEquals(listOf(TermSize(100, 30, 8, 16)), sent)
        job.cancel()
    }

    @Test
    fun `a resize the pane turned down is tried again`() = runTest {
        val sync = PaneSizeSync()
        val sent = mutableListOf<TermSize>()
        var refuse = true
        val job = launch {
            sync.run(MutableStateFlow(true), canResize = { true }) { size ->
                sent += size
                if (refuse) throw IOException("connection dropped")
            }
        }
        runCurrent()
        sync.update(100, 30, 8, 16)
        advanceTimeBy(150)
        advanceTimeBy(150) // the first attempt, which fails
        runCurrent()
        assertEquals(1, sent.size)
        refuse = false
        advanceTimeBy(1_000) // the wait before the retry runs out
        advanceTimeBy(150) // and the retry settles and goes through
        runCurrent()
        assertEquals(listOf(TermSize(100, 30, 8, 16), TermSize(100, 30, 8, 16)), sent)
        job.cancel()
    }

    @Test
    fun `a change after a long idle waits only its settling window`() = runTest {
        val sync = PaneSizeSync()
        val sent = mutableListOf<TermSize>()
        val job = launch {
            sync.run(MutableStateFlow(true), canResize = { true }, sendResize = { sent += it })
        }
        runCurrent()
        sync.update(100, 30, 8, 16)
        advanceTimeBy(150)
        runCurrent()
        assertEquals(listOf(TermSize(100, 30, 8, 16)), sent)
        // The loop sleeps on the wake channel rather than polling for a change, so a keyboard
        // reopened after a quiet minute costs the settling window and nothing more.
        advanceTimeBy(60_000)
        sync.update(90, 24, 8, 16)
        advanceTimeBy(149)
        runCurrent()
        assertEquals(1, sent.size)
        advanceTimeBy(1)
        runCurrent()
        assertEquals(listOf(TermSize(100, 30, 8, 16), TermSize(90, 24, 8, 16)), sent)
        job.cancel()
    }
}