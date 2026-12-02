# vnc-rs, patched for Netcatty

Upstream: [vnc-rs](https://github.com/HsuJv/vnc-rs) 0.6.0 as published on
crates.io (commit `41f974dd928bbe521ccc63faf73d9c5d0b230026`), MIT OR
Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`). Only `src/`, the licences and the
README are kept; upstream's tests, examples and dev-dependencies are not. The
workspace manifest points `vnc-rs` here through `[patch.crates-io]`.

Every change is marked `Netcatty patch` in the source where it is not obvious.

1. **Desktop size limits** (`src/limits.rs`). Upstream accepted at most
   3840×2160 pixels and refused anything larger during the handshake with
   "Image data cannot be decoded correctly": a 5K or 6K display, a HiDPI
   "more space" mode, or several displays shared as one framebuffer could not
   connect at all. Now 16384 per side and 64 Mi pixels in all.
2. **Descriptive errors** (`src/error.rs`, `src/limits.rs`, `src/config.rs`,
   `src/client/connection.rs`, `src/codec/zrle.rs`). A new
   `VncError::Unsupported(String)` replaces `InvalidImageData` where the server
   sent something this client cannot handle — a desktop size out of range, a
   rectangle outside the desktop, an unknown or unrequested encoding, a bad
   ZRLE subencoding — and says which, with the numbers.

To update: replace `src/` with the new release's, reapply the changes above,
and bump the version and commit in this file and in `Cargo.toml`.
