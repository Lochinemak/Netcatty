use crate::{Rect, VncError};
use tokio::io::{AsyncRead, AsyncReadExt};

// Netcatty patch: upstream allowed 8192 per side and 3840×2160 pixels in all,
// which rejects any desktop above 4K: a 5K or 6K display, a HiDPI "more space"
// mode, or several displays side by side (the server shares them as one
// framebuffer). 64 Mi pixels is a 256 MiB RGBA framebuffer.
pub(crate) const MAX_PIXELS: usize = 64 * 1024 * 1024;
pub(crate) const MAX_DIMENSION: u16 = 16384;
pub(crate) const MAX_COMPRESSED: usize = 64 * 1024 * 1024;
pub(crate) const MAX_TEXT: usize = 1024 * 1024;
pub(crate) const MAX_NAME: usize = 4096;

pub(crate) fn dimensions(width: u16, height: u16) -> Result<(), VncError> {
    if width == 0
        || height == 0
        || width > MAX_DIMENSION
        || height > MAX_DIMENSION
        || usize::from(width) * usize::from(height) > MAX_PIXELS
    {
        return Err(VncError::Unsupported(format!(
            "the VNC server reported a {width}×{height} desktop; at most {MAX_DIMENSION} pixels per side and {MAX_PIXELS} in all are supported"
        )));
    }
    Ok(())
}

pub(crate) fn rectangle(rect: &Rect, screen: (u16, u16)) -> Result<(), VncError> {
    if rect.width == 0
        || rect.height == 0
        || u32::from(rect.x) + u32::from(rect.width) > u32::from(screen.0)
        || u32::from(rect.y) + u32::from(rect.height) > u32::from(screen.1)
    {
        return Err(VncError::Unsupported(format!(
            "the VNC server sent a {}×{} rectangle at ({}, {}), outside its {}×{} desktop",
            rect.width, rect.height, rect.x, rect.y, screen.0, screen.1
        )));
    }
    Ok(())
}

pub(crate) async fn string<S: AsyncRead + Unpin>(
    reader: &mut S,
    limit: usize,
) -> Result<String, VncError> {
    let length = reader.read_u32().await? as usize;
    if length > limit {
        return Err(VncError::General("VNC string exceeds size limit".into()));
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
