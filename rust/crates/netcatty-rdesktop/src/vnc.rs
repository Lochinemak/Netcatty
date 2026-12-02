//! VNC (RFB) sessions on top of `vnc-rs`.

use crate::framebuffer::{Framebuffer, Region};
use crate::net::{connect_tcp, with_handshake_timeout, CountingStream};
use crate::{ConnectOptions, EventSink, RemoteEvent, RemoteInput, SessionStats};
use netcatty_core::{CoreError, CoreResult};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::Instant;
use vnc::{PixelFormat, VncClient, VncConnector, VncEncoding, VncError, VncEvent, X11Event};

/// RFB is pull based: the server only sends changes the client asked for.
/// The next incremental update is requested as soon as the previous one has
/// arrived (in `pump`); this is the longest the client goes
/// without asking, for updates that carry nothing to show (an empty update,
/// a bell) and servers that answer a request with nothing instead of
/// holding it until something changes.
const REFRESH_INTERVAL: Duration = Duration::from_millis(33);
/// Decoded rectangles are shown once none has arrived for this long: the
/// tiles of one update come back to back, so the pause marks its end.
const FLUSH_QUIET: Duration = Duration::from_millis(4);
/// Longest a decoded rectangle waits to be shown while an update keeps
/// arriving (a large update over a slow link).
const FLUSH_MAX_DELAY: Duration = Duration::from_millis(40);
/// How often performance counters are reported to the renderer.
const STATS_INTERVAL: Duration = Duration::from_secs(1);

// Pointer button mask bits of the RFB PointerEvent message.
const WHEEL_UP: u8 = 1 << 3;
const WHEEL_DOWN: u8 = 1 << 4;
const WHEEL_LEFT: u8 = 1 << 5;
const WHEEL_RIGHT: u8 = 1 << 6;
/// Most wheel notches forwarded for one input event.
const MAX_WHEEL_NOTCHES: u16 = 8;

pub(crate) async fn run(
    options: &ConnectOptions,
    inputs: &mut UnboundedReceiver<RemoteInput>,
    sink: &EventSink,
) -> CoreResult<()> {
    let bytes_in = Arc::new(AtomicU64::new(0));
    let tcp = CountingStream::new(
        connect_tcp(&options.host, options.port).await?,
        bytes_in.clone(),
    );
    let password = options.password.clone().unwrap_or_default();

    let handshake = async {
        VncConnector::new(tcp)
            // Only polled when the server asks for VNC authentication.
            .set_auth_method(async move { Ok(password) })
            .add_encoding(VncEncoding::Zrle)
            .add_encoding(VncEncoding::CopyRect)
            .add_encoding(VncEncoding::Raw)
            .add_encoding(VncEncoding::DesktopSizePseudo)
            .allow_shared(true)
            .set_pixel_format(PixelFormat::rgba())
            .build()
            .map_err(vnc_error)?
            .try_start()
            .await
            .map_err(vnc_error)?
            .finish()
            .map_err(vnc_error)
    };
    let client = with_handshake_timeout("VNC", handshake).await?;

    let result = pump(&client, inputs, sink, &bytes_in).await;
    let _ = client.close().await;
    result
}

async fn pump(
    client: &VncClient,
    inputs: &mut UnboundedReceiver<RemoteInput>,
    sink: &EventSink,
    bytes_in: &AtomicU64,
) -> CoreResult<()> {
    let mut connected = false;
    let mut buttons = 0u8;
    let mut screen = Screen::default();
    // `vnc-rs` sends the first (full) request itself.
    let mut next_refresh = Instant::now() + REFRESH_INTERVAL;
    let mut stats_since = Instant::now();

    loop {
        let flush_at = screen.flush_deadline();
        // `VncClient::recv_event` holds the client lock while it waits, which
        // would block `input`. `select!` drops the losing futures before it
        // runs a branch, so the lock is free again by the time input is sent.
        tokio::select! {
            event = client.recv_event() => {
                let event = event.map_err(vnc_error)?;
                handle_event(event, &mut connected, &mut screen, sink)?;
            }
            input = inputs.recv() => match input {
                Some(input) => send_input(client, input, &mut buttons).await?,
                // Every handle is gone: nobody can drive or close the
                // session any more.
                None => return Ok(()),
            },
            _ = tokio::time::sleep_until(next_refresh) => {
                request_update(client, &mut next_refresh, &mut screen.stats).await?;
            }
            _ = sleep_until_some(flush_at), if flush_at.is_some() => {
                screen.flush(sink);
                // The update is in: ask for the next one now rather than at
                // the next tick, so a window drag runs at the rate the
                // server and the link allow instead of 30 fps minus a wait.
                request_update(client, &mut next_refresh, &mut screen.stats).await?;
            }
            _ = tokio::time::sleep_until(stats_since + STATS_INTERVAL), if connected => {
                let now = Instant::now();
                let mut stats = std::mem::take(&mut screen.stats);
                stats.interval_ms = now.duration_since(stats_since).as_millis() as u32;
                stats.bytes_in = bytes_in.swap(0, Ordering::Relaxed);
                stats_since = now;
                sink(RemoteEvent::Stats(stats));
            }
        }
    }
}

async fn request_update(
    client: &VncClient,
    next_refresh: &mut Instant,
    stats: &mut SessionStats,
) -> CoreResult<()> {
    client.input(X11Event::Refresh).await.map_err(vnc_error)?;
    *next_refresh = Instant::now() + REFRESH_INTERVAL;
    stats.requests += 1;
    Ok(())
}

/// The framebuffer plus when its pending damage arrived, to decide when an
/// update is complete enough to show.
///
/// `vnc-rs` reports no end of a FramebufferUpdate, only its rectangles (ZRLE
/// in 64×64 tiles). The tiles of one update arrive back to back, so a short
/// pause means the update is complete; a long update over a slow link is
/// still shown at a steady rate rather than all at the end.
#[derive(Default)]
struct Screen {
    framebuffer: Framebuffer,
    first_damage: Option<Instant>,
    last_damage: Option<Instant>,
    /// Counters since the last `Stats` event (`bytes_in` and `interval_ms`
    /// are filled in when it is sent).
    stats: SessionStats,
}

impl Screen {
    fn damaged(&mut self) {
        self.stats.rects += 1;
        let now = Instant::now();
        self.first_damage.get_or_insert(now);
        self.last_damage = Some(now);
    }

    fn flush_deadline(&self) -> Option<Instant> {
        let (first, last) = (self.first_damage?, self.last_damage?);
        Some((last + FLUSH_QUIET).min(first + FLUSH_MAX_DELAY))
    }

    fn flush(&mut self, sink: &EventSink) {
        let first_damage = self.first_damage.take();
        self.last_damage = None;
        if !self.framebuffer.has_damage() {
            return;
        }
        let start = Instant::now();
        let (frames, pixels) = self.framebuffer.flush(sink);
        let stats = &mut self.stats;
        stats.updates += 1;
        stats.frames_out += frames;
        stats.pixels_out += pixels;
        stats.send_us += start.elapsed().as_micros() as u64;
        if let Some(first) = first_damage {
            stats.buffer_us += start.duration_since(first).as_micros() as u64;
        }
    }

    fn resize(&mut self, width: u16, height: u16) {
        self.framebuffer.resize(width, height);
        self.first_damage = None;
        self.last_damage = None;
    }
}

async fn sleep_until_some(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

fn handle_event(
    event: VncEvent,
    connected: &mut bool,
    screen: &mut Screen,
    sink: &EventSink,
) -> CoreResult<()> {
    match event {
        VncEvent::SetResolution(size) => {
            let (width, height) = (size.width, size.height);
            screen.resize(width, height);
            if *connected {
                sink(RemoteEvent::Resize { width, height });
            } else {
                *connected = true;
                sink(RemoteEvent::Connected { width, height });
            }
        }
        VncEvent::RawImage(rect, rgba) => {
            let expected = usize::from(rect.width) * usize::from(rect.height) * 4;
            if rgba.len() != expected {
                tracing::debug!(
                    len = rgba.len(),
                    expected,
                    "dropping malformed VNC rectangle"
                );
                return Ok(());
            }
            let region = Region::new(rect.x, rect.y, rect.width, rect.height);
            screen.framebuffer.put(region, &rgba);
            screen.damaged();
        }
        // Applied to the local copy rather than forwarded: the renderer must
        // not copy pixels whose update is still waiting here to be flushed.
        VncEvent::Copy(dst, src) => {
            let region = Region::new(dst.x, dst.y, dst.width, dst.height);
            screen.framebuffer.copy(src.x, src.y, region);
            screen.damaged();
        }
        VncEvent::Bell => sink(RemoteEvent::Bell),
        VncEvent::Text(text) => sink(RemoteEvent::Clipboard(text)),
        VncEvent::Error(message) => return Err(CoreError::network(message)),
        // Cursor shapes, JPEG rectangles and layout notifications are never
        // requested (see the encodings in `run`).
        _ => {}
    }
    Ok(())
}

async fn send_input(client: &VncClient, input: RemoteInput, buttons: &mut u8) -> CoreResult<()> {
    match input {
        RemoteInput::Pointer {
            x,
            y,
            buttons: mask,
        } => {
            *buttons = mask & 0b111;
            pointer(client, x, y, *buttons).await
        }
        RemoteInput::Wheel {
            x,
            y,
            delta_x,
            delta_y,
        } => {
            // RFB models a wheel notch as a press and release of a virtual button.
            for (delta, positive, negative) in [
                (delta_y, WHEEL_UP, WHEEL_DOWN),
                (delta_x, WHEEL_RIGHT, WHEEL_LEFT),
            ] {
                let bit = if delta > 0 { positive } else { negative };
                for _ in 0..delta.unsigned_abs().min(MAX_WHEEL_NOTCHES) {
                    pointer(client, x, y, *buttons | bit).await?;
                    pointer(client, x, y, *buttons).await?;
                }
            }
            Ok(())
        }
        RemoteInput::Key { down, keysym, .. } => {
            if keysym == 0 {
                return Ok(());
            }
            client
                .input(X11Event::KeyEvent((keysym, down).into()))
                .await
                .map_err(vnc_error)
        }
        RemoteInput::Clipboard(text) => {
            // An over-long clipboard is not worth ending the session for.
            if let Err(err) = client.input(X11Event::CopyText(text)).await {
                tracing::debug!(%err, "VNC clipboard text rejected");
            }
            Ok(())
        }
        RemoteInput::Refresh => client.input(X11Event::FullRefresh).await.map_err(vnc_error),
        // The VNC server dictates its framebuffer size; the renderer scales.
        RemoteInput::Resize { .. } => Ok(()),
    }
}

async fn pointer(client: &VncClient, x: u16, y: u16, buttons: u8) -> CoreResult<()> {
    client
        .input(X11Event::PointerEvent((x, y, buttons).into()))
        .await
        .map_err(vnc_error)
}

fn vnc_error(err: VncError) -> CoreError {
    match err {
        VncError::WrongPassword | VncError::NoPassword => {
            CoreError::auth("VNC authentication failed: wrong or missing password")
        }
        VncError::ClientNotRunning => CoreError::network("the VNC server closed the connection"),
        // Already says what the server sent and why it cannot be shown.
        VncError::Unsupported(message) => CoreError::network(message),
        other => CoreError::network(format!("VNC error: {other}")),
    }
}
