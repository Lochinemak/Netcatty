/**
 * Pauses the looping CSS animations while nobody is looking at the window.
 *
 * Chromium (WebView2 on Windows, Electron) composites a fresh frame for every
 * frame an animation runs, even an 8px spinner, so one endless animation left
 * on screen costs several percent of a core in the GPU process for as long as
 * the app is open. Marking `<html data-window-inactive>` while the window is
 * unfocused or hidden lets the rules in `index.css` hold those animations, and
 * the compositor goes idle.
 *
 * The window starts out active: a window shown before its webview takes focus
 * must not freeze the spinners the user is watching. It turns inactive only on
 * a real `blur` (or when hidden) and active again on focus or any input.
 */

export const WINDOW_INACTIVE_ATTRIBUTE = 'data-window-inactive';

type ActivityDocument = Pick<
  Document,
  'documentElement' | 'hidden' | 'hasFocus' | 'addEventListener' | 'removeEventListener'
>;
type ActivityWindow = Pick<Window, 'addEventListener' | 'removeEventListener' | 'setTimeout' | 'clearTimeout'>;

const ACTIVATING_EVENTS = ['focusin', 'pointerdown', 'keydown'] as const;

export const installInactiveWindowAnimationPause = (
  doc: ActivityDocument = document,
  win: ActivityWindow = window,
): (() => void) => {
  let pendingBlurCheck: ReturnType<typeof setTimeout> | null = null;

  const setInactive = (inactive: boolean) => {
    const root = doc.documentElement;
    if (inactive) root.setAttribute(WINDOW_INACTIVE_ATTRIBUTE, '');
    else root.removeAttribute(WINDOW_INACTIVE_ATTRIBUTE);
  };

  const cancelBlurCheck = () => {
    if (pendingBlurCheck === null) return;
    win.clearTimeout(pendingBlurCheck);
    pendingBlurCheck = null;
  };

  const onActive = () => {
    cancelBlurCheck();
    if (!doc.hidden) setInactive(false);
  };

  // `blur` also fires when focus moves into an iframe of this page; by the
  // next task `hasFocus()` tells that apart from the window losing focus.
  const onBlur = () => {
    cancelBlurCheck();
    pendingBlurCheck = win.setTimeout(() => {
      pendingBlurCheck = null;
      if (doc.hidden || !doc.hasFocus()) setInactive(true);
    }, 0);
  };

  const onVisibilityChange = () => {
    if (doc.hidden) {
      cancelBlurCheck();
      setInactive(true);
    } else if (doc.hasFocus()) {
      setInactive(false);
    }
  };

  win.addEventListener('focus', onActive);
  win.addEventListener('blur', onBlur);
  doc.addEventListener('visibilitychange', onVisibilityChange);
  for (const event of ACTIVATING_EVENTS) doc.addEventListener(event, onActive, true);
  if (doc.hidden) setInactive(true);

  return () => {
    cancelBlurCheck();
    win.removeEventListener('focus', onActive);
    win.removeEventListener('blur', onBlur);
    doc.removeEventListener('visibilitychange', onVisibilityChange);
    for (const event of ACTIVATING_EVENTS) doc.removeEventListener(event, onActive, true);
    setInactive(false);
  };
};
