//! Shared connection helpers.

use netcatty_core::{CoreError, CoreResult};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Upper bound for everything between the TCP connect and the first frame
/// (TLS, authentication, capability exchange). A server that accepts the
/// connection and then stalls must not leave the session "connecting" forever.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(45);

/// Open the TCP connection of a session, with a bounded wait.
pub(crate) async fn connect_tcp(host: &str, port: u16) -> CoreResult<TcpStream> {
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| CoreError::timeout(format!("connecting to {host}:{port} timed out")))?
        .map_err(|err| CoreError::network(format!("cannot connect to {host}:{port}: {err}")))?;
    // Input latency matters more than throughput for a desktop session.
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Run a protocol handshake with [`HANDSHAKE_TIMEOUT`]. `protocol` names the
/// protocol in the error message.
pub(crate) async fn with_handshake_timeout<T>(
    protocol: &str,
    handshake: impl Future<Output = CoreResult<T>>,
) -> CoreResult<T> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| {
            CoreError::timeout(format!(
                "{protocol} handshake timed out after {} seconds",
                HANDSHAKE_TIMEOUT.as_secs()
            ))
        })?
}

/// A stream that adds every byte it reads to a shared counter, for the
/// session statistics. Writes pass through uncounted.
pub(crate) struct CountingStream<S> {
    inner: S,
    bytes_in: Arc<AtomicU64>,
}

impl<S> CountingStream<S> {
    pub(crate) fn new(inner: S, bytes_in: Arc<AtomicU64>) -> Self {
        Self { inner, bytes_in }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        let read = buf.filled().len() - before;
        if read > 0 {
            self.bytes_in.fetch_add(read as u64, Ordering::Relaxed);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
