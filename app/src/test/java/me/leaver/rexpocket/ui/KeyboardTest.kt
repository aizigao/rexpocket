package me.leaver.rexpocket.ui

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The two keyboards a terminal lives with. The screen's shrinks the pane to the room above it, so
 * the header and the pane switcher make way for rows the program is given, and a keyboard on the
 * desk sends its keys to the pane without the screen's bar in the way.
 */
class KeyboardTest {
    @Test
    fun `the key bar goes with a keyboard on the desk, unless it was asked for`() {
        assertFalse(keyBarShown(hardwareKeyboard = true, always = false))
        assertTrue(keyBarShown(hardwareKeyboard = true, always = true))
        assertTrue(keyBarShown(hardwareKeyboard = false, always = false))
        assertTrue(keyBarShown(hardwareKeyboard = false, always = true))
    }

    @Test
    fun `the session header hides only while the soft keyboard is up`() {
        assertFalse(showSessionTopBar(imeUp = true))
        assertTrue(showSessionTopBar(imeUp = false))
    }

    @Test
    fun `the pane switcher hides with the soft keyboard but not for one pane`() {
        assertFalse(showPaneBar(paneCount = 2, imeUp = true))
        assertTrue(showPaneBar(paneCount = 2, imeUp = false))
        assertFalse(showPaneBar(paneCount = 1, imeUp = false))
    }
}