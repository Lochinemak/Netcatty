//! Client-side copy of a VNC framebuffer and the damage waiting to be shown.
//!
//! VNC decoders hand out an update in small pieces: `vnc-rs` splits a ZRLE
//! rectangle into 64×64 tiles and reports each one on its own. Forwarding
//! every tile to the renderer costs one IPC message and one canvas paint per
//! tile, and the user watches the screen fill in tile by tile, left to right
//! and top to bottom. Instead the tiles are drawn here, into a framebuffer the
//! engine owns, and the changed area is sent in a few coalesced rectangles
//! once the update has (most likely) finished arriving.

use crate::{EventSink, RemoteEvent};

/// Most rectangles sent for one flush; beyond that their union is sent.
const MAX_FRAMES_PER_FLUSH: usize = 16;

/// A rectangle in framebuffer pixels. Edges are `u32` so `x + width` never
/// overflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Region {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Region {
    pub fn new(x: u16, y: u16, width: u16, height: u16) -> Self {
        Self {
            x: x.into(),
            y: y.into(),
            width: width.into(),
            height: height.into(),
        }
    }

    fn right(&self) -> u32 {
        self.x + self.width
    }

    fn bottom(&self) -> u32 {
        self.y + self.height
    }

    fn area(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }

    fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// The part of `self` inside a `width`×`height` framebuffer.
    fn clip(&self, width: u32, height: u32) -> Self {
        let x = self.x.min(width);
        let y = self.y.min(height);
        Self {
            x,
            y,
            width: self.right().min(width) - x,
            height: self.bottom().min(height) - y,
        }
    }

    fn union(&self, other: &Self) -> Self {
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        Self {
            x,
            y,
            width: self.right().max(other.right()) - x,
            height: self.bottom().max(other.bottom()) - y,
        }
    }
}

/// The remote desktop as last decoded, plus the regions not yet sent.
#[derive(Debug, Default)]
pub(crate) struct Framebuffer {
    width: u32,
    height: u32,
    /// Tightly packed opaque RGBA, rows top to bottom.
    pixels: Vec<u8>,
    damage: Vec<Region>,
}

impl Framebuffer {
    /// Reallocate for a new desktop size. The old content and any unsent
    /// damage are gone: the renderer clears its canvas on resize too, and the
    /// server repaints.
    pub fn resize(&mut self, width: u16, height: u16) {
        self.width = width.into();
        self.height = height.into();
        self.pixels = vec![0; self.width as usize * self.height as usize * 4];
        self.damage.clear();
    }

    pub fn has_damage(&self) -> bool {
        !self.damage.is_empty()
    }

    /// Draw a `width`×`height` RGBA rectangle at (`x`, `y`). Alpha is forced
    /// opaque. Pixels outside the framebuffer are dropped.
    pub fn put(&mut self, region: Region, rgba: &[u8]) {
        let clipped = region.clip(self.width, self.height);
        if clipped.is_empty() || rgba.len() < region.area() as usize * 4 {
            return;
        }
        let src_stride = region.width as usize * 4;
        let row_len = clipped.width as usize * 4;
        let src_x = (clipped.x - region.x) as usize * 4;
        for row in 0..clipped.height as usize {
            let src_row = (clipped.y - region.y) as usize + row;
            let src = &rgba[src_row * src_stride + src_x..][..row_len];
            let dst_start = self.offset(clipped.x, clipped.y + row as u32);
            let dst = &mut self.pixels[dst_start..dst_start + row_len];
            dst.copy_from_slice(src);
            crate::make_opaque(dst);
        }
        self.damage.push(clipped);
    }

    /// Copy the `width`×`height` rectangle at (`src_x`, `src_y`) to `dst`.
    /// Source and destination may overlap (scrolling).
    pub fn copy(&mut self, src_x: u16, src_y: u16, dst: Region) {
        let dst = dst.clip(self.width, self.height);
        let src = Region {
            x: src_x.into(),
            y: src_y.into(),
            width: dst.width,
            height: dst.height,
        }
        .clip(self.width, self.height);
        if src.is_empty() {
            return;
        }
        let row_len = src.width as usize * 4;
        let mut scratch = Vec::with_capacity(row_len * src.height as usize);
        for row in 0..src.height {
            let start = self.offset(src.x, src.y + row);
            scratch.extend_from_slice(&self.pixels[start..start + row_len]);
        }
        for (row, line) in scratch.chunks_exact(row_len).enumerate() {
            let start = self.offset(dst.x, dst.y + row as u32);
            self.pixels[start..start + row_len].copy_from_slice(line);
        }
        self.damage.push(Region {
            x: dst.x,
            y: dst.y,
            width: src.width,
            height: src.height,
        });
    }

    /// Send the damaged area to the renderer and forget it. Returns the
    /// number of frames sent and their pixels.
    pub fn flush(&mut self, sink: &EventSink) -> (u32, u64) {
        let (mut frames, mut pixels) = (0, 0);
        for region in coalesce(std::mem::take(&mut self.damage)) {
            frames += 1;
            pixels += region.area();
            sink(RemoteEvent::Frame {
                // A region is clipped to the framebuffer, whose size is u16.
                x: region.x as u16,
                y: region.y as u16,
                width: region.width as u16,
                height: region.height as u16,
                rgba: self.read(region),
            });
        }
        (frames, pixels)
    }

    fn offset(&self, x: u32, y: u32) -> usize {
        (y as usize * self.width as usize + x as usize) * 4
    }

    fn read(&self, region: Region) -> Vec<u8> {
        let row_len = region.width as usize * 4;
        let mut out = Vec::with_capacity(row_len * region.height as usize);
        for row in 0..region.height {
            let start = self.offset(region.x, region.y + row);
            out.extend_from_slice(&self.pixels[start..start + row_len]);
        }
        out
    }
}

/// Merge the damaged regions into a few rectangles to send.
///
/// Decoder tiles of one update form rows of equal height: rows are joined
/// first, then stacked rows of equal span. When that still leaves too many
/// rectangles, or they cover most of their union anyway, the union is sent.
pub(crate) fn coalesce(mut regions: Vec<Region>) -> Vec<Region> {
    regions.retain(|r| !r.is_empty());
    let Some(union) = regions.iter().copied().reduce(|a, b| a.union(&b)) else {
        return Vec::new();
    };

    regions.sort_by_key(|r| (r.y, r.height, r.x));
    let mut rows: Vec<Region> = Vec::with_capacity(regions.len());
    for region in regions {
        match rows.last_mut() {
            Some(last)
                if last.y == region.y
                    && last.height == region.height
                    && region.x <= last.right() =>
            {
                last.width = last.right().max(region.right()) - last.x;
            }
            _ => rows.push(region),
        }
    }

    rows.sort_by_key(|r| (r.x, r.width, r.y));
    let mut joined: Vec<Region> = Vec::with_capacity(rows.len());
    for row in rows {
        match joined.last_mut() {
            Some(last) if last.x == row.x && last.width == row.width && row.y <= last.bottom() => {
                last.height = last.bottom().max(row.bottom()) - last.y;
            }
            _ => joined.push(row),
        }
    }

    let covered: u64 = joined.iter().map(Region::area).sum();
    if joined.len() > MAX_FRAMES_PER_FLUSH || covered * 4 >= union.area() * 3 {
        vec![union]
    } else {
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn region(x: u32, y: u32, width: u32, height: u32) -> Region {
        Region {
            x,
            y,
            width,
            height,
        }
    }

    fn collect(fb: &mut Framebuffer) -> Vec<RemoteEvent> {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink_events = events.clone();
        let sink: EventSink = Arc::new(move |event| sink_events.lock().unwrap().push(event));
        let _ = fb.flush(&sink);
        let out = events.lock().unwrap().clone();
        out
    }

    /// `width`×`height` RGBA where pixel (x, y) is [x, y, tag, 0].
    fn pattern(width: u16, height: u16, tag: u8) -> Vec<u8> {
        let mut out = Vec::new();
        for y in 0..height {
            for x in 0..width {
                out.extend_from_slice(&[x as u8, y as u8, tag, 0]);
            }
        }
        out
    }

    #[test]
    fn tiles_of_one_update_become_one_frame() {
        // A 130×70 ZRLE rectangle arrives as 64×64 tiles: 3 columns, 2 rows.
        let mut tiles = Vec::new();
        for y in [0, 64] {
            for x in [0, 64, 128] {
                tiles.push(region(x, y, 64.min(130 - x), 64.min(70 - y)));
            }
        }
        assert_eq!(coalesce(tiles), vec![region(0, 0, 130, 70)]);
    }

    #[test]
    fn distant_regions_stay_apart() {
        let regions = vec![region(0, 0, 10, 10), region(500, 400, 20, 5)];
        let mut out = coalesce(regions.clone());
        out.sort_by_key(|r| r.x);
        assert_eq!(out, regions);
    }

    #[test]
    fn many_scattered_regions_collapse_to_their_union() {
        let regions: Vec<_> = (0..40).map(|i| region(i * 20, i * 10, 2, 2)).collect();
        assert_eq!(coalesce(regions), vec![region(0, 0, 782, 392)]);
    }

    #[test]
    fn nothing_to_coalesce() {
        assert!(coalesce(Vec::new()).is_empty());
        assert!(coalesce(vec![region(5, 5, 0, 3)]).is_empty());
    }

    #[test]
    fn put_draws_opaque_pixels_and_flush_sends_them_once() {
        let mut fb = Framebuffer::default();
        fb.resize(4, 2);
        fb.put(Region::new(0, 0, 2, 2), &pattern(2, 2, 7));
        fb.put(Region::new(2, 0, 2, 2), &pattern(2, 2, 9));
        assert!(fb.has_damage());

        let events = collect(&mut fb);
        assert_eq!(events.len(), 1);
        let RemoteEvent::Frame {
            x,
            y,
            width,
            height,
            rgba,
        } = &events[0]
        else {
            panic!("expected a frame, got {:?}", events[0]);
        };
        assert_eq!((*x, *y, *width, *height), (0, 0, 4, 2));
        // Row 0: the left tile's (0,0), (1,0), then the right tile's.
        assert_eq!(
            &rgba[..16],
            &[0, 0, 7, 255, 1, 0, 7, 255, 0, 0, 9, 255, 1, 0, 9, 255]
        );
        assert_eq!(&rgba[16..20], &[0, 1, 7, 255]);

        assert!(!fb.has_damage());
        assert!(collect(&mut fb).is_empty());
    }

    #[test]
    fn put_clips_to_the_framebuffer() {
        let mut fb = Framebuffer::default();
        fb.resize(3, 3);
        fb.put(Region::new(2, 2, 2, 2), &pattern(2, 2, 1));
        let events = collect(&mut fb);
        assert_eq!(
            events,
            vec![RemoteEvent::Frame {
                x: 2,
                y: 2,
                width: 1,
                height: 1,
                rgba: vec![0, 0, 1, 255],
            }]
        );
        // A short buffer is ignored rather than read past its end.
        fb.put(Region::new(0, 0, 2, 2), &[0; 4]);
        assert!(!fb.has_damage());
    }

    #[test]
    fn copy_handles_overlap_like_a_scroll() {
        let mut fb = Framebuffer::default();
        fb.resize(1, 4);
        // Column of rows 0..4 tagged by their y.
        fb.put(Region::new(0, 0, 1, 4), &pattern(1, 4, 0));
        let _ = collect(&mut fb);

        // Scroll up by one row: rows 1..4 move to 0..3.
        fb.copy(0, 1, Region::new(0, 0, 1, 3));
        let events = collect(&mut fb);
        let RemoteEvent::Frame { rgba, height, .. } = &events[0] else {
            panic!("expected a frame");
        };
        assert_eq!(*height, 3);
        let ys: Vec<u8> = rgba.chunks_exact(4).map(|p| p[1]).collect();
        assert_eq!(ys, vec![1, 2, 3]);
    }

    #[test]
    fn resize_drops_pending_damage() {
        let mut fb = Framebuffer::default();
        fb.resize(2, 2);
        fb.put(Region::new(0, 0, 1, 1), &[1, 2, 3, 4]);
        fb.resize(4, 4);
        assert!(!fb.has_damage());
    }
}
