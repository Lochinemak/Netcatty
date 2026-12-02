//! `netcatty-rdesktop` — embedded remote desktop sessions.
//!
//! A remote desktop session is the graphical counterpart of a terminal
//! session: the backend owns the protocol connection, decodes the server's
//! framebuffer updates and hands them to the renderer as RGBA rectangles; the
//! renderer paints them on a `<canvas>` and sends pointer / keyboard input
//! back. Two protocols are supported:
//!
//! * **VNC** (RFB) through `vnc-rs` — see [`vnc`].
//! * **RDP** through IronRDP — see [`rdp`].
//!
//! Both engines speak the same [`RemoteEvent`] / [`RemoteInput`] vocabulary so
//! the renderer needs a single view for them.

mod framebuffer;
mod net;
pub mod rdp;
pub mod vnc;

use netcatty_core::{CoreError, CoreResult};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Smallest and largest desktop size requested from a server. RDP servers
/// reject sizes outside this range; the renderer scales the canvas anyway.
pub const MIN_DESKTOP_SIZE: u16 = 200;
pub const MAX_DESKTOP_SIZE: u16 = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteProtocol {
    Vnc,
    Rdp,
}

impl RemoteProtocol {
    /// Well-known port of the protocol.
    pub fn default_port(self) -> u16 {
        match self {
            Self::Vnc => 5900,
            Self::Rdp => 3389,
        }
    }
}

/// Everything needed to open a remote desktop session.
#[derive(Clone)]
pub struct ConnectOptions {
    pub protocol: RemoteProtocol,
    pub host: String,
    pub port: u16,
    /// RDP user name. Unused by VNC (classic VNC auth has no user name).
    pub username: Option<String>,
    pub password: Option<String>,
    /// RDP logon domain.
    pub domain: Option<String>,
    /// Desktop size requested from an RDP server. VNC servers dictate their
    /// own framebuffer size, so this is only a hint there.
    pub width: u16,
    pub height: u16,
}

impl fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never log the password.
        f.debug_struct("ConnectOptions")
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("domain", &self.domain)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

/// What the backend tells the renderer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteEvent {
    /// The session is established; `width`×`height` is the remote desktop size.
    Connected {
        width: u16,
        height: u16,
    },
    /// The remote desktop changed size. The canvas must be reallocated; the
    /// server repaints it afterwards.
    Resize {
        width: u16,
        height: u16,
    },
    /// A rectangle of new pixels: `width * height * 4` bytes of RGBA, rows top
    /// to bottom, alpha always opaque.
    Frame {
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        rgba: Vec<u8>,
    },
    /// Copy a rectangle of the current framebuffer to another position.
    CopyRect {
        src_x: u16,
        src_y: u16,
        dst_x: u16,
        dst_y: u16,
        width: u16,
        height: u16,
    },
    /// The remote clipboard changed.
    Clipboard(String),
    Bell,
    /// Performance counters since the previous `Stats`, about once a second.
    Stats(SessionStats),
    /// The session ended. Emitted exactly once, always last. `error` is
    /// `None` for a deliberate close.
    Closed {
        error: Option<String>,
    },
}

/// Performance counters of a session over `interval_ms` (see
/// `RemoteDesktopStats` in `netcatty-core` for the meaning of each).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub interval_ms: u32,
    pub bytes_in: u64,
    pub rects: u32,
    pub updates: u32,
    pub requests: u32,
    pub frames_out: u32,
    pub pixels_out: u64,
    pub buffer_us: u64,
    pub send_us: u64,
    pub decode_us: u64,
}

/// How often a session reports its [`SessionStats`].
pub(crate) const STATS_INTERVAL: Duration = Duration::from_secs(1);

impl SessionStats {
    /// Take the counters gathered since `*since`, filling in the interval and
    /// the bytes read (from the connection's byte counter, which is reset),
    /// and start the next interval now.
    pub(crate) fn take(&mut self, since: &mut Instant, bytes_in: &AtomicU64) -> SessionStats {
        let now = Instant::now();
        let mut stats = std::mem::take(self);
        stats.interval_ms = now.duration_since(*since).as_millis() as u32;
        stats.bytes_in = bytes_in.swap(0, Ordering::Relaxed);
        *since = now;
        stats
    }
}

/// What the renderer tells the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteInput {
    /// Pointer position in remote desktop pixels plus the pressed-button
    /// mask: bit 0 left, bit 1 middle, bit 2 right.
    Pointer { x: u16, y: u16, buttons: u8 },
    /// Wheel movement in notches at the given position. Positive `delta_y`
    /// scrolls up (away from the user), positive `delta_x` scrolls right.
    Wheel {
        x: u16,
        y: u16,
        delta_x: i16,
        delta_y: i16,
    },
    /// A key transition. `keysym` is the X11 keysym (used by VNC), `scancode`
    /// the PC set-1 scancode with `0xE000` or-ed in for extended keys (used
    /// by RDP). Either may be 0 when the key has no mapping in that space.
    Key {
        down: bool,
        keysym: u32,
        scancode: u16,
    },
    /// Text placed on the local clipboard, offered to the remote side.
    Clipboard(String),
    /// Ask the server to resend the whole desktop.
    Refresh,
    /// The viewer's size changed: ask the server for a desktop of this size
    /// (RDP Display Control). The server answers with
    /// [`RemoteEvent::Resize`] once it has switched, or not at all when it
    /// does not support resizing; the renderer keeps scaling either way. VNC
    /// ignores it.
    Resize { width: u16, height: u16 },
}

/// Receives the events of one session. Called from the session task.
pub type EventSink = Arc<dyn Fn(RemoteEvent) + Send + Sync>;

/// Handle to a running session. Dropping it does **not** end the session;
/// call [`RemoteDesktopHandle::close`].
#[derive(Clone)]
pub struct RemoteDesktopHandle {
    input: mpsc::UnboundedSender<RemoteInput>,
    cancel: CancellationToken,
}

impl RemoteDesktopHandle {
    /// Queue an input for the session. Returns `false` once it has ended.
    pub fn send(&self, input: RemoteInput) -> bool {
        self.input.send(input).is_ok()
    }

    /// End the session. Idempotent; [`RemoteEvent::Closed`] follows.
    pub fn close(&self) {
        self.cancel.cancel();
    }

    pub fn is_closed(&self) -> bool {
        self.input.is_closed()
    }
}

/// Start a session on the current Tokio runtime. Connection progress and
/// failure are both reported through `sink`: a failed connect yields a single
/// [`RemoteEvent::Closed`] carrying the error.
pub fn spawn(options: ConnectOptions, sink: EventSink) -> RemoteDesktopHandle {
    spawn_engine(options, sink, |options, mut inputs, sink| async move {
        match options.protocol {
            RemoteProtocol::Vnc => vnc::run(&options, &mut inputs, &sink).await,
            RemoteProtocol::Rdp => rdp::run(&options, &mut inputs, &sink).await,
        }
    })
}

/// [`spawn`] with the protocol engine supplied by the caller (tests inject a
/// misbehaving one).
///
/// The engine runs in a task of its own: whatever happens to it (an error, a
/// cancellation, a panic) the supervising task still emits exactly one
/// [`RemoteEvent::Closed`]. A panic inside the engine used to take the whole
/// session task with it, and the renderer stayed on "connecting" forever.
fn spawn_engine<F, Fut>(options: ConnectOptions, sink: EventSink, engine: F) -> RemoteDesktopHandle
where
    F: FnOnce(ConnectOptions, mpsc::UnboundedReceiver<RemoteInput>, EventSink) -> Fut,
    Fut: Future<Output = CoreResult<()>> + Send + 'static,
{
    let (input, inputs) = mpsc::unbounded_channel();
    let cancel = CancellationToken::new();
    let handle = RemoteDesktopHandle {
        input,
        cancel: cancel.clone(),
    };
    let protocol = options.protocol;
    let host = options.host.clone();
    let mut worker = tokio::spawn(engine(options, inputs, sink.clone()));

    tokio::spawn(async move {
        let result: CoreResult<()> = tokio::select! {
            _ = cancel.cancelled() => {
                // `Closed` means the connection is gone: wait for the abort
                // to drop the engine (and its socket) first.
                worker.abort();
                let _ = (&mut worker).await;
                Ok(())
            }
            joined = &mut worker => match joined {
                Ok(result) => result,
                Err(err) if err.is_panic() => Err(CoreError::internal(format!(
                    "remote desktop session crashed: {}",
                    panic_message(err.into_panic())
                ))),
                // Aborted: only `cancel` does that, and it is handled above.
                Err(_) => Ok(()),
            },
        };
        let error = result.err().map(|err| err.message);
        if let Some(error) = &error {
            tracing::warn!(protocol = ?protocol, host = %host, %error, "remote desktop session failed");
        }
        sink(RemoteEvent::Closed { error });
    });

    handle
}

/// The message of a panic payload, for the `Closed` event of a crashed engine.
fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic".to_owned()
    }
}

/// Clamp a requested desktop dimension into the supported range.
pub fn clamp_desktop_size(value: u16) -> u16 {
    value.clamp(MIN_DESKTOP_SIZE, MAX_DESKTOP_SIZE)
}

/// Force every pixel of an RGBA buffer opaque. Servers leave the fourth byte
/// undefined, and a canvas would otherwise show transparent holes.
pub(crate) fn make_opaque(rgba: &mut [u8]) {
    for pixel in rgba.chunks_exact_mut(4) {
        pixel[3] = 0xFF;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ports_match_the_protocols() {
        assert_eq!(RemoteProtocol::Vnc.default_port(), 5900);
        assert_eq!(RemoteProtocol::Rdp.default_port(), 3389);
    }

    #[test]
    fn desktop_size_is_clamped() {
        assert_eq!(clamp_desktop_size(0), MIN_DESKTOP_SIZE);
        assert_eq!(clamp_desktop_size(1280), 1280);
        assert_eq!(clamp_desktop_size(u16::MAX), MAX_DESKTOP_SIZE);
    }

    #[tokio::test(start_paused = true)]
    async fn taking_stats_reports_the_interval_and_starts_a_new_one() {
        let bytes_in = AtomicU64::new(0);
        let mut since = Instant::now();
        let mut stats = SessionStats {
            updates: 3,
            decode_us: 40,
            ..SessionStats::default()
        };
        bytes_in.fetch_add(1500, Ordering::Relaxed);
        tokio::time::advance(Duration::from_millis(1250)).await;

        let taken = stats.take(&mut since, &bytes_in);
        assert_eq!(taken.interval_ms, 1250);
        assert_eq!(taken.bytes_in, 1500);
        assert_eq!((taken.updates, taken.decode_us), (3, 40));
        // Everything starts again from zero, now.
        assert_eq!(stats, SessionStats::default());
        assert_eq!(bytes_in.load(Ordering::Relaxed), 0);
        assert_eq!(since, Instant::now());
    }

    #[test]
    fn make_opaque_only_touches_alpha() {
        let mut pixels = vec![1, 2, 3, 0, 4, 5, 6, 7];
        make_opaque(&mut pixels);
        assert_eq!(pixels, vec![1, 2, 3, 255, 4, 5, 6, 255]);
    }

    #[test]
    fn debug_output_never_contains_the_password() {
        let options = ConnectOptions {
            protocol: RemoteProtocol::Rdp,
            host: "example.test".into(),
            port: 3389,
            username: Some("alice".into()),
            password: Some("hunter2".into()),
            domain: None,
            width: 1280,
            height: 800,
        };
        let debug = format!("{options:?}");
        assert!(!debug.contains("hunter2"));
        assert!(debug.contains("<redacted>"));
    }

    #[tokio::test]
    async fn a_failed_connect_reports_one_closed_event_with_the_error() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let sink: EventSink = Arc::new(move |event| {
            let _ = tx.send(event);
        });
        // Port 1 on localhost is closed: the connect is refused immediately.
        let handle = spawn(
            ConnectOptions {
                protocol: RemoteProtocol::Vnc,
                host: "127.0.0.1".into(),
                port: 1,
                username: None,
                password: None,
                domain: None,
                width: 800,
                height: 600,
            },
            sink,
        );
        let event = rx.recv().await.expect("a closed event");
        match event {
            RemoteEvent::Closed { error } => assert!(error.is_some()),
            other => panic!("unexpected event {other:?}"),
        }
        assert!(rx.recv().await.is_none(), "closed is the last event");
        assert!(!handle.send(RemoteInput::Refresh));
    }

    #[tokio::test]
    async fn a_crashed_engine_still_reports_closed_with_the_error() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let sink: EventSink = Arc::new(move |event| {
            let _ = tx.send(event);
        });
        let handle = spawn_engine(
            ConnectOptions {
                protocol: RemoteProtocol::Rdp,
                host: "example.test".into(),
                port: 3389,
                username: None,
                password: None,
                domain: None,
                width: 800,
                height: 600,
            },
            sink,
            |_options, _inputs, _sink| async { panic!("no crypto provider") },
        );
        match rx.recv().await.expect("a closed event") {
            RemoteEvent::Closed { error: Some(error) } => {
                assert!(error.contains("crashed"), "{error}");
                assert!(error.contains("no crypto provider"), "{error}");
            }
            other => panic!("unexpected event {other:?}"),
        }
        assert!(rx.recv().await.is_none(), "closed is the last event");
        assert!(!handle.send(RemoteInput::Refresh));
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_never_answers_the_handshake_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accept and stay silent: the X.224 negotiation never gets a reply.
        tokio::spawn(async move {
            let _held = listener.accept().await;
            std::future::pending::<()>().await;
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let sink: EventSink = Arc::new(move |event| {
            let _ = tx.send(event);
        });
        let _handle = spawn(
            ConnectOptions {
                protocol: RemoteProtocol::Rdp,
                host: "127.0.0.1".into(),
                port,
                username: Some("user".into()),
                password: Some("pass".into()),
                domain: None,
                width: 800,
                height: 600,
            },
            sink,
        );
        match rx.recv().await.expect("a closed event") {
            RemoteEvent::Closed { error: Some(error) } => {
                assert!(error.contains("timed out"), "{error}");
            }
            other => panic!("unexpected event {other:?}"),
        }
    }

    #[tokio::test]
    async fn closing_a_session_reports_closed_without_an_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accept and stay silent, so the handshake never completes.
        tokio::spawn(async move {
            let _held = listener.accept().await;
            std::future::pending::<()>().await;
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let sink: EventSink = Arc::new(move |event| {
            let _ = tx.send(event);
        });
        let handle = spawn(
            ConnectOptions {
                protocol: RemoteProtocol::Rdp,
                host: "127.0.0.1".into(),
                port,
                username: Some("user".into()),
                password: Some("pass".into()),
                domain: None,
                width: 800,
                height: 600,
            },
            sink,
        );
        handle.close();
        assert_eq!(rx.recv().await, Some(RemoteEvent::Closed { error: None }));
    }
}
