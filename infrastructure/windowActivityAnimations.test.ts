import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  WINDOW_INACTIVE_ATTRIBUTE,
  installInactiveWindowAnimationPause,
} from './windowActivityAnimations';

type Listener = () => void;

const createTarget = () => {
  const listeners = new Map<string, Set<Listener>>();
  return {
    addEventListener: (type: string, listener: Listener) => {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type)!.add(listener);
    },
    removeEventListener: (type: string, listener: Listener) => {
      listeners.get(type)?.delete(listener);
    },
    dispatch: (type: string) => {
      for (const listener of listeners.get(type) ?? []) listener();
    },
    count: () => [...listeners.values()].reduce((sum, set) => sum + set.size, 0),
  };
};

const createEnv = () => {
  const attributes = new Set<string>();
  const docTarget = createTarget();
  const winTarget = createTarget();
  const timers: Array<() => void> = [];
  const state = { hidden: false, focused: true };
  const doc = {
    ...docTarget,
    documentElement: {
      setAttribute: (name: string) => { attributes.add(name); },
      removeAttribute: (name: string) => { attributes.delete(name); },
    },
    get hidden() { return state.hidden; },
    hasFocus: () => state.focused,
  };
  const win = {
    ...winTarget,
    setTimeout: (fn: () => void) => { timers.push(fn); return timers.length as unknown as number; },
    clearTimeout: (id: number) => { timers[id - 1] = () => {}; },
  };
  const flushTimers = () => { while (timers.length) timers.shift()!(); };
  const inactive = () => attributes.has(WINDOW_INACTIVE_ATTRIBUTE);
  return { doc, win, state, flushTimers, inactive };
};

const install = (env: ReturnType<typeof createEnv>) =>
  installInactiveWindowAnimationPause(env.doc as never, env.win as never);

test('a window starts active so its spinners run before the webview takes focus', () => {
  const env = createEnv();
  env.state.focused = false;
  install(env);
  assert.equal(env.inactive(), false);
});

test('losing focus pauses after the blur settles; focus resumes', () => {
  const env = createEnv();
  install(env);
  env.state.focused = false;
  env.win.dispatch('blur');
  assert.equal(env.inactive(), false, 'decided on the next task, not during blur');
  env.flushTimers();
  assert.equal(env.inactive(), true);

  env.state.focused = true;
  env.win.dispatch('focus');
  assert.equal(env.inactive(), false);
});

test('blur into an iframe of the page keeps animations running', () => {
  const env = createEnv();
  install(env);
  env.win.dispatch('blur'); // hasFocus() stays true: focus is in a child frame
  env.flushTimers();
  assert.equal(env.inactive(), false);
});

test('input before the blur check lands cancels it', () => {
  const env = createEnv();
  install(env);
  env.state.focused = false;
  env.win.dispatch('blur');
  env.doc.dispatch('pointerdown');
  env.flushTimers();
  assert.equal(env.inactive(), false);
});

test('hiding the window pauses; showing it focused resumes', () => {
  const env = createEnv();
  install(env);
  env.state.hidden = true;
  env.doc.dispatch('visibilitychange');
  assert.equal(env.inactive(), true);

  env.state.hidden = false;
  env.doc.dispatch('visibilitychange');
  assert.equal(env.inactive(), false);
});

test('dispose removes every listener and the attribute', () => {
  const env = createEnv();
  const dispose = install(env);
  env.state.hidden = true;
  env.doc.dispatch('visibilitychange');
  dispose();
  assert.equal(env.inactive(), false);
  assert.equal(env.doc.count(), 0);
  assert.equal(env.win.count(), 0);
});

const indexCss = readFileSync(fileURLToPath(new URL('../index.css', import.meta.url)), 'utf8');

const ruleBody = (selector: string): string => {
  const start = indexCss.indexOf(`${selector} {`);
  assert.notEqual(start, -1, `${selector} rule exists`);
  return indexCss.slice(start, indexCss.indexOf('}', start));
};

test('idle indicators stop animating on their own', () => {
  // These sit on screen for hours while the user does nothing; an endless
  // animation there keeps the GPU process busy the whole time.
  for (const selector of ['.session-activity-dot', '.coding-cli-icon-waiting']) {
    assert.doesNotMatch(ruleBody(selector), /infinite/, `${selector} must not loop forever`);
  }
});

test('every endless animation in index.css pauses while the window is inactive', () => {
  const pauseStart = indexCss.indexOf(`html[${WINDOW_INACTIVE_ATTRIBUTE}] :is(`);
  assert.notEqual(pauseStart, -1, 'pause rule exists');
  const pausedList = indexCss.slice(pauseStart, indexCss.indexOf(')', pauseStart));

  const looping = new Set<string>();
  const rule = /([^{}]+)\{([^{}]*)\}/g;
  for (const match of indexCss.matchAll(rule)) {
    if (!/animation:[^;]*\binfinite\b/.test(match[2])) continue;
    for (const selector of match[1].split(',')) {
      const className = selector.trim().match(/^\.[\w-]+/)?.[0];
      if (className) looping.add(className);
    }
  }
  assert.ok(looping.size > 0);
  for (const className of looping) {
    assert.ok(pausedList.includes(className), `${className} loops forever but is not paused`);
  }
});
