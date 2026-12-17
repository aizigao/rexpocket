package me.leaver.rexpocket.ui

import android.content.res.Configuration
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalConfiguration

// The two keyboards a terminal has to live with: the screen's, which comes and goes over the pane,
// and a real one on the desk, which needs the screen's bar out of the way.

/**
 * True while a keyboard that is not the screen's is attached: a tablet's cover, a keyboard over
 * Bluetooth or USB, a window on a desk. The activity handles `keyboard` and `keyboardHidden`
 * itself, so the configuration changes when one is connected or taken away rather than the app
 * being restarted around it.
 */
@Composable
internal fun rememberHardwareKeyboard(): Boolean {
    val configuration = LocalConfiguration.current
    return configuration.keyboard == Configuration.KEYBOARD_QWERTY &&
        configuration.hardKeyboardHidden == Configuration.HARDKEYBOARDHIDDEN_NO
}

/**
 * Whether the key bar is drawn. It is the screen keyboard's bar - the keys a phone's keyboard has
 * no room for - so with a keyboard on the desk it is in the way and the pane gets the space, unless
 * someone asked to keep it.
 */
internal fun keyBarShown(hardwareKeyboard: Boolean, always: Boolean): Boolean = always || !hardwareKeyboard

/**
 * Whether the session header is drawn. The keyboard takes the bottom of the screen and the pane
 * above it shrinks to what is left; the header would cost rows out of that and hide the program's
 * top line, so it goes while the keyboard is up.
 */
internal fun showSessionTopBar(imeUp: Boolean): Boolean = !imeUp

/**
 * Whether the pane switcher is drawn. It switches panes rather than typing into one, so it costs
 * rows the keyboard's pane has none to spare, and only exists at all when there is a choice to
 * make.
 */
internal fun showPaneBar(paneCount: Int, imeUp: Boolean): Boolean = paneCount > 1 && !imeUp

internal fun shouldFreezeTerminalGrid(
    imeVisible: Boolean,
    imeBottomPx: Int,
    composeOpen: Boolean,
    keyBarAnimating: Boolean,
    keyBarTemporary: Boolean,
    resizeOnKeyboard: Boolean = false,
): Boolean {
    if (composeOpen || keyBarAnimating) return true
    if (resizeOnKeyboard) return imeVisible != (imeBottomPx > 0)
    return imeVisible || imeBottomPx > 0 || keyBarTemporary
}

internal fun shouldHideTerminalChrome(
    resizeOnKeyboard: Boolean,
    imeVisible: Boolean,
    imeBottomPx: Int,
    dock: Boolean,
): Boolean = resizeOnKeyboard && dock && imeVisible && imeBottomPx > 0
