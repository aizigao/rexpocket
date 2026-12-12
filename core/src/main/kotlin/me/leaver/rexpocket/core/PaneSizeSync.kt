package me.leaver.rexpocket.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import java.util.concurrent.atomic.AtomicReference

/**
 * Tracks the phone's terminal grid dimensions and pushes resize RPCs while this phone owns the pane.
 */
internal class PaneSizeSync(initial: TermSize = TermSize(80, 24, 8, 16)) {
    /**
     * The size the phone wants and the number of the change that produced it. The number is what
     * makes a resize safe to send: a call records the number it carried, not the size it carried,
     * so a change made while that call was in flight is still a change waiting to be sent.
     */
    private class Wanted(val size: TermSize, val version: Long)

    private val wanted = AtomicReference(Wanted(initial, 0L))

    /** The version Rex has been given, or [NOTHING_SENT] until a call has gone through. */
    @Volatile private var appliedVersion = NOTHING_SENT

    fun update(cols: Int, rows: Int, cellWidthPx: Int, cellHeightPx: Int) {
        val next = TermSize(
            cols.coerceIn(20, 400),
            rows.coerceIn(4, 200),
            cellWidthPx.coerceIn(1, 128),
            cellHeightPx.coerceIn(1, 128),
        )
        while (true) {
            val current = wanted.get()
            if (current.size == next) return
            if (wanted.compareAndSet(current, Wanted(next, current.version + 1))) return
        }
    }

    /** Forces the next [run] iteration to re-send the current size. */
    fun invalidate() {
        while (true) {
            val current = wanted.get()
            if (wanted.compareAndSet(current, Wanted(current.size, current.version + 1))) return
        }
    }

    /** Applies the phone's size to the pane whenever it changes, while this phone owns it. */
    suspend fun run(
        attached: StateFlow<Boolean>,
        canResize: () -> Boolean,
        sendResize: suspend (TermSize) -> Unit,
    ) {
        while (true) {
            val target = wanted.get()
            // A released pane is the desktop's, at the desktop's size. Sending ours would resize it
            // behind the user's back, which is the one thing release promises not to do.
            if (!canResize()) {
                delay(RELEASE_WAIT_MS)
                continue
            }
            // What Rex has is what the phone asks for: wait for an actual change rather than send
            // the same grid again. update() and invalidate() are what move this on.
            if (appliedVersion == target.version) {
                delay(IDLE_POLL_MS)
                continue
            }
            delay(RESIZE_SETTLE_MS)
            if (!canResize()) continue
            // The viewport moves as the keyboard and the chrome come and go, so only a size still
            // wanted when the settling wait ends is worth a resize: a later change restarts it.
            val settled = wanted.get()
            if (settled.version != target.version) continue
            try {
                sendResize(settled.size)
                // Recorded after the call, and by version: a change made during it has a newer
                // number than this one, so the loop sends that size next instead of losing it.
                appliedVersion = settled.version
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Nothing else starts this loop again, so it must not end here. A call cut short by
                // a dropped connection waits for the next one, which re-sends the same size; one Rex
                // turned down is tried again in a moment.
                if (attached.value) delay(RESIZE_RETRY_MS) else attached.first { it }
                continue
            }
        }
    }

    private companion object {
        /** The version no call has been made for yet, so even the initial size goes out once. */
        const val NOTHING_SENT = -1L
        /** Wait before a resize Rex turned down is sent again. */
        const val RESIZE_RETRY_MS = 1_000L
        /** How long the viewport must stay unchanged before resizing the remote PTY. */
        const val RESIZE_SETTLE_MS = 150L
        /** How often a released pane looks again at whether it may resume sizing itself. */
        const val RELEASE_WAIT_MS = 250L
        /** How often an idle loop looks again for a size that changed. */
        const val IDLE_POLL_MS = 100L
    }
}