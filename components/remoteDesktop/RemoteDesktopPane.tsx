import { Activity, GripVertical, Monitor, RefreshCcw, X } from 'lucide-react';
import React, { useCallback, useEffect, useRef, useState } from 'react';

import { useI18n } from '../../application/i18n/I18nProvider';
import { useRemoteDesktopBackend } from '../../application/state/useRemoteDesktopBackend';
import { isEncryptedCredentialPlaceholder } from '../../domain/credentials';
import {
  accumulateWheelNotches,
  domButtonsToRemoteMask,
  mapPointerToRemote,
  resolveRemoteDesktopPort,
  resolveRemoteKeyEvent,
  summarizeRemoteDesktopStats,
  type RemoteDesktopEvent,
  type RemoteDesktopInputEvent,
  type RemoteDesktopProtocol,
  type RemoteDesktopStatsSummary,
} from '../../domain/remoteDesktop';
import { resolveHostAuth } from '../../domain/sshAuth';
import { cn } from '../../lib/utils';
import type { Host, Identity, SSHKey, TerminalSession } from '../../types';
import { Button } from '../ui/button';

const DEFAULT_DESKTOP_SIZE = { width: 1280, height: 800 };
const MIN_REQUEST_SIZE = { width: 800, height: 600 };
const MAX_REQUEST_SIZE = 4096;
/**
 * How long the pane size must stay put before an RDP resize is requested.
 * Every resize makes the server reallocate and repaint the whole desktop, so
 * a window drag asks once, when it settles, the way the Windows App does.
 */
export const RDP_RESIZE_SETTLE_MS = 400;

export interface RemoteDesktopPaneProps {
  host: Host;
  protocol: RemoteDesktopProtocol;
  sessionId: string;
  keys: SSHKey[];
  identities: Identity[];
  isVisible: boolean;
  isFocused: boolean;
  inWorkspace: boolean;
  sessionDisplayName?: string;
  onStatusChange?: (sessionId: string, status: TerminalSession['status']) => void;
  onCloseSession?: (sessionId: string) => void;
  /** Starts dragging this pane out of / between workspace tabs. */
  onDetachPointerDown?: (event: React.PointerEvent<HTMLElement>) => void;
}

const formatRate = (value: number, digits = 0) => value.toFixed(digits);

/** The latest performance stats with the desktop size they were taken at. */
interface StatsView {
  summary: RemoteDesktopStatsSummary;
  width: number;
  height: number;
}

type ConnectionState =
  | { status: 'connecting' }
  | { status: 'connected' }
  | { status: 'disconnected'; error?: string };

/** RDP desktop size to request: the pane size, clamped and made even. */
export function resolveRequestedDesktopSize(box: { width: number; height: number } | null): {
  width: number;
  height: number;
} {
  if (!box || box.width < 1 || box.height < 1) return DEFAULT_DESKTOP_SIZE;
  const even = (value: number, min: number) => {
    const clamped = Math.min(Math.max(Math.round(value), min), MAX_REQUEST_SIZE);
    return clamped - (clamped % 2);
  };
  return {
    width: even(box.width, MIN_REQUEST_SIZE.width),
    height: even(box.height, MIN_REQUEST_SIZE.height),
  };
}

/**
 * A VNC / RDP session rendered in a terminal pane slot. The backend decodes
 * the remote framebuffer and streams RGBA rectangles; this view paints them
 * on a canvas scaled to fit the pane and sends pointer / keyboard input back.
 * An RDP desktop is also resized to follow the pane.
 */
export const RemoteDesktopPane: React.FC<RemoteDesktopPaneProps> = ({
  host,
  protocol,
  sessionId,
  keys,
  identities,
  isVisible,
  isFocused,
  inWorkspace,
  sessionDisplayName,
  onStatusChange,
  onCloseSession,
  onDetachPointerDown,
}) => {
  const { t } = useI18n();
  const backend = useRemoteDesktopBackend();
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const [state, setState] = useState<ConnectionState>({ status: 'connecting' });
  const [attempt, setAttempt] = useState(0);
  const [showStats, setShowStats] = useState(false);
  const [statsView, setStatsView] = useState<StatsView | null>(null);
  const showStatsRef = useRef(showStats);
  showStatsRef.current = showStats;
  // Painting measured here since the last backend stats event.
  const rendererStatsRef = useRef({ frames: 0, paintMs: 0 });

  // Backend session id of the current attempt, and its remote desktop size.
  const backendIdRef = useRef<string | null>(null);
  const remoteSizeRef = useRef({ width: 0, height: 0 });
  // RDP desktop size last asked of the server (at connect or by a resize).
  const requestedSizeRef = useRef<{ width: number; height: number } | null>(null);
  const pendingInputRef = useRef<RemoteDesktopInputEvent[]>([]);
  const flushHandleRef = useRef<number | null>(null);
  const pressedKeysRef = useRef(new Map<string, { key: string; code: string }>());
  const wheelRemainderRef = useRef({ x: 0, y: 0 });
  const lastPointerRef = useRef({ x: 0, y: 0, buttons: 0 });

  const onStatusChangeRef = useRef(onStatusChange);
  onStatusChangeRef.current = onStatusChange;
  // Connection parameters are read when an attempt starts; editing the host
  // while connected must not tear the session down.
  const connectionRef = useRef({ host, keys, identities, protocol });
  connectionRef.current = { host, keys, identities, protocol };

  const flushInput = useCallback(() => {
    flushHandleRef.current = null;
    const events = pendingInputRef.current;
    const backendId = backendIdRef.current;
    if (events.length === 0) return;
    pendingInputRef.current = [];
    if (!backendId) return;
    backend.sendInput(backendId, events);
  }, [backend]);

  const queueInput = useCallback((event: RemoteDesktopInputEvent) => {
    if (!backendIdRef.current) return;
    const queue = pendingInputRef.current;
    const last = queue[queue.length - 1];
    // Pointer moves outpace the frame rate: keep only the newest position
    // while the button state is unchanged.
    if (event.type === 'pointer' && last?.type === 'pointer' && last.buttons === event.buttons) {
      queue[queue.length - 1] = event;
    } else {
      queue.push(event);
    }
    if (flushHandleRef.current === null) {
      flushHandleRef.current = window.requestAnimationFrame(flushInput);
    }
  }, [flushInput]);

  const handleEvent = useCallback((event: RemoteDesktopEvent) => {
    const canvas = canvasRef.current;
    switch (event.type) {
      case 'connected':
      case 'resize': {
        remoteSizeRef.current = { width: event.width, height: event.height };
        if (canvas) {
          // Resizing a canvas clears it; the server repaints afterwards.
          canvas.width = event.width;
          canvas.height = event.height;
        }
        if (event.type === 'connected') {
          setState({ status: 'connected' });
          onStatusChangeRef.current?.(sessionId, 'connected');
        }
        break;
      }
      case 'frame': {
        const context = canvas?.getContext('2d');
        if (!context) break;
        const start = performance.now();
        context.putImageData(new ImageData(event.rgba, event.width, event.height), event.x, event.y);
        rendererStatsRef.current.frames += 1;
        rendererStatsRef.current.paintMs += performance.now() - start;
        break;
      }
      case 'copyRect': {
        const context = canvas?.getContext('2d');
        if (!context || !canvas) break;
        const start = performance.now();
        context.drawImage(
          canvas,
          event.srcX, event.srcY, event.width, event.height,
          event.dstX, event.dstY, event.width, event.height,
        );
        rendererStatsRef.current.frames += 1;
        rendererStatsRef.current.paintMs += performance.now() - start;
        break;
      }
      case 'stats': {
        const renderer = rendererStatsRef.current;
        rendererStatsRef.current = { frames: 0, paintMs: 0 };
        if (!showStatsRef.current) break;
        setStatsView({
          summary: summarizeRemoteDesktopStats(event, renderer, Date.now()),
          ...remoteSizeRef.current,
        });
        break;
      }
      case 'clipboard': {
        // Remote copy → local clipboard, like every desktop viewer does.
        backend.writeClipboardText(event.text);
        break;
      }
      case 'closed': {
        backendIdRef.current = null;
        pendingInputRef.current = [];
        pressedKeysRef.current.clear();
        setState({ status: 'disconnected', error: event.error });
        onStatusChangeRef.current?.(sessionId, 'disconnected');
        break;
      }
      default:
        break;
    }
  }, [backend, sessionId]);

  // One connection per attempt. `attempt` changes on "Reconnect".
  useEffect(() => {
    const { host: target, keys: sshKeys, identities: ids, protocol: proto } = connectionRef.current;
    let cancelled = false;

    const fail = (error: string) => {
      if (cancelled) return;
      setState({ status: 'disconnected', error });
      onStatusChangeRef.current?.(sessionId, 'disconnected');
    };

    setState({ status: 'connecting' });
    onStatusChangeRef.current?.(sessionId, 'connecting');
    remoteSizeRef.current = { width: 0, height: 0 };
    rendererStatsRef.current = { frames: 0, paintMs: 0 };
    setStatsView(null);

    if (!backend.available()) {
      fail(t('remoteDesktop.error.unsupported'));
      return undefined;
    }

    const auth = resolveHostAuth({ host: target, keys: sshKeys, identities: ids });
    // A value that is still an encrypted blob means the vault could not be
    // decrypted; sending it would just lock the account out.
    if (isEncryptedCredentialPlaceholder(auth.password)) {
      fail(t('remoteDesktop.error.credentialsUnavailable'));
      return undefined;
    }
    if (proto === 'rdp' && !auth.username?.trim()) {
      fail(t('remoteDesktop.error.usernameRequired'));
      return undefined;
    }

    const body = bodyRef.current;
    const size = resolveRequestedDesktopSize(
      body ? { width: body.clientWidth, height: body.clientHeight } : null,
    );
    requestedSizeRef.current = size;

    // Dial on the next microtask, not inside the effect. React StrictMode
    // (dev) mounts, unmounts and remounts synchronously; an attempt that is
    // cancelled that way must never reach the server. A second RDP logon for
    // the same account disconnects the first, so the throw-away connection of
    // the discarded mount used to kick out the real one.
    void Promise.resolve().then(() => {
      if (cancelled) return undefined;
      return backend.start(
        {
          protocol: proto,
          hostname: target.hostname,
          port: resolveRemoteDesktopPort(proto, target.port),
          username: proto === 'rdp' ? auth.username?.trim() : undefined,
          password: auth.password || undefined,
          domain: proto === 'rdp' ? target.rdpDomain?.trim() || undefined : undefined,
          width: size.width,
          height: size.height,
        },
        (event) => {
          if (!cancelled) handleEvent(event);
        },
      ).then((backendId) => {
        if (cancelled) {
          backend.close(backendId);
          return;
        }
        backendIdRef.current = backendId;
      });
    }).catch((error: unknown) => {
      fail(error instanceof Error ? error.message : String(error));
    });

    const pressedKeys = pressedKeysRef.current;
    return () => {
      cancelled = true;
      const backendId = backendIdRef.current;
      backendIdRef.current = null;
      pendingInputRef.current = [];
      pressedKeys.clear();
      if (flushHandleRef.current !== null) {
        window.cancelAnimationFrame(flushHandleRef.current);
        flushHandleRef.current = null;
      }
      if (backendId) backend.close(backendId);
    };
    // `t` is intentionally not a dependency: a language switch must not reconnect.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [attempt, backend, handleEvent, sessionId]);

  // An RDP desktop follows the pane size: once the pane has stopped changing
  // size, ask the server for a matching desktop. It confirms with a `resize`
  // event; a server without Display Control ignores the request and the
  // desktop stays scaled to fit. VNC servers dictate their own size.
  useEffect(() => {
    if (protocol !== 'rdp' || state.status !== 'connected') return undefined;
    const body = bodyRef.current;
    if (!body || typeof ResizeObserver === 'undefined') return undefined;
    let timer: number | null = null;
    const request = () => {
      timer = null;
      // A pane in a background tab has no layout; keep the current desktop.
      if (body.clientWidth < 1 || body.clientHeight < 1) return;
      const size = resolveRequestedDesktopSize({ width: body.clientWidth, height: body.clientHeight });
      const last = requestedSizeRef.current;
      if (last && last.width === size.width && last.height === size.height) return;
      requestedSizeRef.current = size;
      queueInput({ type: 'resize', ...size });
    };
    const observer = new ResizeObserver(() => {
      if (timer !== null) window.clearTimeout(timer);
      timer = window.setTimeout(request, RDP_RESIZE_SETTLE_MS);
    });
    observer.observe(body);
    return () => {
      observer.disconnect();
      if (timer !== null) window.clearTimeout(timer);
    };
  }, [protocol, queueInput, state.status]);

  // Keyboard focus follows the pane focus, like a terminal.
  useEffect(() => {
    if (isVisible && isFocused && state.status === 'connected') {
      canvasRef.current?.focus({ preventScroll: true });
    }
  }, [isFocused, isVisible, state.status]);

  const pointerPosition = useCallback((event: { clientX: number; clientY: number }) => {
    const canvas = canvasRef.current;
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    const { width, height } = remoteSizeRef.current;
    if (width === 0 || height === 0) return null;
    return mapPointerToRemote(event.clientX - rect.left, event.clientY - rect.top, {
      boxWidth: rect.width,
      boxHeight: rect.height,
      remoteWidth: width,
      remoteHeight: height,
    });
  }, []);

  const handlePointer = useCallback((event: React.PointerEvent<HTMLCanvasElement>) => {
    const position = pointerPosition(event);
    if (!position) return;
    const buttons = domButtonsToRemoteMask(event.buttons);
    lastPointerRef.current = { ...position, buttons };
    queueInput({ type: 'pointer', ...position, buttons });
  }, [pointerPosition, queueInput]);

  // Reconcile held modifiers against the DOM pointer event before a mouse
  // press so Shift+click selection and Ctrl+click work even when the modifier
  // was pressed before focusing the canvas, and stale modifiers are cleared.
  const reconcileModifiersForPointerDown = useCallback((event: React.PointerEvent<HTMLCanvasElement>) => {
    const modifiers: Array<{
      held: boolean;
      key: string;
      leftCode: string;
      rightCode: string;
    }> = [
      { held: event.shiftKey, key: 'Shift', leftCode: 'ShiftLeft', rightCode: 'ShiftRight' },
      { held: event.ctrlKey, key: 'Control', leftCode: 'ControlLeft', rightCode: 'ControlRight' },
      { held: event.altKey, key: 'Alt', leftCode: 'AltLeft', rightCode: 'AltRight' },
      { held: event.metaKey, key: 'Meta', leftCode: 'MetaLeft', rightCode: 'MetaRight' },
    ];
    const pressed = pressedKeysRef.current;
    for (const mod of modifiers) {
      const hasLeft = pressed.has(mod.leftCode);
      const hasRight = pressed.has(mod.rightCode);
      const hasKey = pressed.has(mod.key);
      const tracked = hasLeft || hasRight || hasKey;
      if (mod.held && !tracked) {
        const input = resolveRemoteKeyEvent({ key: mod.key, code: mod.leftCode }, true);
        if (input) {
          pressed.set(mod.leftCode, { key: mod.key, code: mod.leftCode });
          queueInput(input);
        }
      } else if (!mod.held && tracked) {
        for (const id of [mod.leftCode, mod.rightCode, mod.key]) {
          const heldEntry = pressed.get(id);
          if (!heldEntry) continue;
          pressed.delete(id);
          const input = resolveRemoteKeyEvent(heldEntry, false);
          if (input) queueInput(input);
        }
      }
    }
  }, [queueInput]);

  const handlePointerDown = useCallback((event: React.PointerEvent<HTMLCanvasElement>) => {
    event.currentTarget.focus({ preventScroll: true });
    // Keep receiving moves and the release when a drag leaves the canvas.
    try {
      event.currentTarget.setPointerCapture(event.pointerId);
    } catch {
      // Capture is best effort (synthetic pointers cannot be captured).
    }
    reconcileModifiersForPointerDown(event);
    handlePointer(event);
  }, [handlePointer, reconcileModifiersForPointerDown]);

  // `wheel` must be a non-passive native listener to stop the page scrolling.
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const position = pointerPosition(event);
      if (!position) return;
      const vertical = accumulateWheelNotches(wheelRemainderRef.current.y, event.deltaY, event.deltaMode, 'y');
      const horizontal = accumulateWheelNotches(wheelRemainderRef.current.x, event.deltaX, event.deltaMode, 'x');
      wheelRemainderRef.current = { x: horizontal.remainder, y: vertical.remainder };
      if (vertical.notches === 0 && horizontal.notches === 0) return;
      queueInput({ type: 'wheel', ...position, deltaX: horizontal.notches, deltaY: vertical.notches });
    };
    canvas.addEventListener('wheel', onWheel, { passive: false });
    return () => canvas.removeEventListener('wheel', onWheel);
  }, [pointerPosition, queueInput]);

  const handleKey = useCallback((event: React.KeyboardEvent<HTMLCanvasElement>, down: boolean) => {
    // App hotkeys are consumed in the capture phase before this runs, so
    // everything arriving here belongs to the remote desktop.
    event.preventDefault();
    event.stopPropagation();
    const input = resolveRemoteKeyEvent(event, down);
    if (!input) return;
    const id = event.code || event.key;
    if (down) pressedKeysRef.current.set(id, { key: event.key, code: event.code });
    else pressedKeysRef.current.delete(id);
    queueInput(input);
  }, [queueInput]);

  // Keys held while focus leaves would stay pressed on the remote side.
  const releaseHeldInput = useCallback(() => {
    for (const held of pressedKeysRef.current.values()) {
      const input = resolveRemoteKeyEvent(held, false);
      if (input) queueInput(input);
    }
    pressedKeysRef.current.clear();
    if (lastPointerRef.current.buttons !== 0) {
      lastPointerRef.current = { ...lastPointerRef.current, buttons: 0 };
      queueInput({ type: 'pointer', ...lastPointerRef.current });
    }
  }, [queueInput]);

  useEffect(() => {
    window.addEventListener('blur', releaseHeldInput);
    return () => window.removeEventListener('blur', releaseHeldInput);
  }, [releaseHeldInput]);

  const handleReconnect = useCallback(() => setAttempt((value) => value + 1), []);
  const handleToggleStats = useCallback(() => {
    setShowStats((value) => !value);
    // Shown again from the next stats event, not from a stale one.
    setStatsView(null);
  }, []);
  const handleClose = useCallback(() => onCloseSession?.(sessionId), [onCloseSession, sessionId]);

  const title = sessionDisplayName || host.label || host.hostname;
  const endpoint = `${host.hostname}:${resolveRemoteDesktopPort(protocol, host.port)}`;

  return (
    <div
      className="flex h-full w-full flex-col bg-background text-foreground"
      data-section="remote-desktop-pane"
      data-remote-desktop-protocol={protocol}
      data-remote-desktop-status={state.status}
    >
      <div className="flex h-7 shrink-0 items-center gap-1 border-b border-border/60 px-1.5 text-[11px]">
        {inWorkspace && onDetachPointerDown && (
          <div
            role="button"
            tabIndex={-1}
            title={t('terminal.toolbar.dragPane')}
            aria-label={t('terminal.toolbar.dragPane')}
            className="flex h-6 w-5 shrink-0 cursor-grab items-center justify-center rounded-md opacity-45 transition-colors hover:bg-secondary/80 hover:opacity-90 active:cursor-grabbing"
            data-terminal-detach-drag-handle="true"
            onPointerDown={onDetachPointerDown}
          >
            <GripVertical size={12} strokeWidth={2} aria-hidden="true" />
          </div>
        )}
        <Monitor size={12} className="shrink-0 opacity-70" aria-hidden="true" />
        <span className="min-w-0 truncate font-semibold" title={title}>{title}</span>
        <span className="shrink-0 rounded bg-primary/10 px-1.5 py-0.5 text-[10px] leading-none text-primary">
          {protocol.toUpperCase()}
        </span>
        <span className="min-w-0 truncate text-muted-foreground" title={endpoint}>{endpoint}</span>
        <div className="ml-auto flex shrink-0 items-center gap-0.5">
          <Button
            variant="ghost"
            size="icon"
            className={cn('h-6 w-6', showStats && 'bg-secondary text-primary')}
            title={t('remoteDesktop.stats.toggle')}
            aria-label={t('remoteDesktop.stats.toggle')}
            aria-pressed={showStats}
            onClick={handleToggleStats}
          >
            <Activity size={12} />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="h-6 w-6"
            title={t('remoteDesktop.reconnect')}
            aria-label={t('remoteDesktop.reconnect')}
            onClick={handleReconnect}
          >
            <RefreshCcw size={12} />
          </Button>
          {onCloseSession && (
            <Button
              variant="ghost"
              size="icon"
              className="h-6 w-6"
              title={t('remoteDesktop.close')}
              aria-label={t('remoteDesktop.close')}
              onClick={handleClose}
            >
              <X size={12} />
            </Button>
          )}
        </div>
      </div>

      <div ref={bodyRef} className="relative min-h-0 flex-1 overflow-hidden bg-black">
        <canvas
          ref={canvasRef}
          tabIndex={0}
          data-remote-desktop-input="true"
          aria-label={t('remoteDesktop.canvasLabel', { host: title })}
          className={cn(
            'absolute inset-0 h-full w-full object-contain outline-none',
            state.status !== 'connected' && 'opacity-30',
            // RDP composites the remote pointer into the framebuffer and
            // moves it locally on every input event, so the local cursor
            // would only show up as a second pointer. VNC keeps it: the
            // server draws its cursor a network round trip late, if at all.
            protocol === 'rdp' && state.status === 'connected' && 'cursor-none',
          )}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointer}
          onPointerUp={handlePointer}
          onPointerCancel={releaseHeldInput}
          onKeyDown={(event) => handleKey(event, true)}
          onKeyUp={(event) => handleKey(event, false)}
          onBlur={releaseHeldInput}
          onContextMenu={(event) => event.preventDefault()}
        />
        {showStats && state.status === 'connected' && (
          <div
            className="pointer-events-none absolute left-2 top-2 rounded bg-black/75 px-2 py-1.5 font-mono text-[10px] leading-4 text-white/90"
            data-remote-desktop-stats="true"
          >
            {statsView ? (
              <StatsLines view={statsView} protocol={protocol} t={t} />
            ) : (
              <span>{t('remoteDesktop.stats.waiting')}</span>
            )}
          </div>
        )}
        {state.status !== 'connected' && (
          <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 p-6 text-center text-sm text-white/90">
            {state.status === 'connecting' ? (
              <span>{t('remoteDesktop.status.connecting', { host: endpoint })}</span>
            ) : (
              <>
                <span className="font-medium">{t('remoteDesktop.status.disconnected')}</span>
                {state.error && (
                  <span className="max-w-xl break-words text-xs text-white/70">{state.error}</span>
                )}
                <Button size="sm" variant="secondary" onClick={handleReconnect}>
                  <RefreshCcw size={14} className="mr-1.5" /> {t('remoteDesktop.reconnect')}
                </Button>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
RemoteDesktopPane.displayName = 'RemoteDesktopPane';

const StatsLines: React.FC<{
  view: StatsView;
  protocol: RemoteDesktopProtocol;
  t: ReturnType<typeof useI18n>['t'];
}> = ({ view, protocol, t }) => {
  const { summary } = view;
  // A VNC client asks for each update and batches what arrives; an RDP server
  // pushes updates that are shown as soon as they are decoded, and decoding
  // (H.264, RemoteFX) is where an RDP session spends its time.
  const protocolRows: Array<[string, string]> = protocol === 'rdp'
    ? [
      [t('remoteDesktop.stats.tiles'), `${formatRate(summary.rectsPerSec)}/s`],
      [t('remoteDesktop.stats.decode'), `${formatRate(summary.decodeMsPerSec, 1)} ms/s`],
    ]
    : [
      [t('remoteDesktop.stats.requests'), `${formatRate(summary.requestsPerSec)}/s`],
      [t('remoteDesktop.stats.tiles'), `${formatRate(summary.rectsPerSec)}/s`],
      [t('remoteDesktop.stats.buffer'), `${formatRate(summary.bufferMs, 1)} ms`],
    ];
  const rows: Array<[string, string]> = [
    [t('remoteDesktop.stats.desktop'), `${view.width}×${view.height}`],
    [t('remoteDesktop.stats.network'), `${formatRate(summary.networkMBps, 2)} MB/s`],
    [t('remoteDesktop.stats.updates'), `${formatRate(summary.updatesPerSec)}/s`],
    ...protocolRows,
    [
      t('remoteDesktop.stats.framesOut'),
      `${formatRate(summary.framesOutPerSec)}/s · ${formatRate(summary.outMBps, 1)} MB/s`,
    ],
    [t('remoteDesktop.stats.send'), `${formatRate(summary.sendMsPerSec, 1)} ms/s`],
    [t('remoteDesktop.stats.channel'), `${formatRate(summary.channelLagMs)} ms`],
    [t('remoteDesktop.stats.framesIn'), `${formatRate(summary.framesInPerSec)}/s`],
    [t('remoteDesktop.stats.paint'), `${formatRate(summary.paintMsPerSec, 1)} ms/s`],
  ];
  return (
    <table>
      <tbody>
        {rows.map(([label, value]) => (
          <tr key={label}>
            <td className="pr-3 text-white/60">{label}</td>
            <td className="text-right tabular-nums">{value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
};
