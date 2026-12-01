//! Windows: fall back to a WebView2 Fixed Version runtime shipped beside the
//! executable (`WebView2\`, the portable ZIP "with WebView2") on machines
//! that have no Evergreen runtime and no admin rights to install one.
//!
//! An installed Evergreen runtime always wins: it receives security updates,
//! a fixed one does not. The fallback is the variable the WebView2 loader
//! reads, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, set before Tauri creates any
//! webview; one already set by the user is left alone.
//!
//! On Windows 10 (and on Windows 11 from runtime 156) a fixed runtime outside
//! Program Files also needs read access for the AppContainer the renderer
//! runs in, or the renderer crashes. Microsoft's distribution guide grants it
//! with `icacls`; the user owns the folder they unpacked, so that works
//! without elevation. A marker file records the path it was granted for, so
//! it runs once, and again after the folder is copied elsewhere (a copy
//! re-inherits its ACL from the new parent).

use std::path::{Path, PathBuf};

/// Directory beside the executable holding the Fixed Version runtime.
const BUNDLED_DIR: &str = "WebView2";
/// The WebView2 loader's override for the runtime location.
#[cfg(windows)]
const BROWSER_FOLDER_ENV: &str = "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER";
/// Written inside the runtime folder once its ACL has been extended.
const ACL_MARKER: &str = ".netcatty-acl";

/// `<exe_dir>\WebView2` when it holds a runtime (`msedgewebview2.exe`).
fn bundled_runtime(exe_dir: &Path) -> Option<PathBuf> {
    let dir = exe_dir.join(BUNDLED_DIR);
    dir.join("msedgewebview2.exe").is_file().then_some(dir)
}

/// Whether the AppContainer grant still has to run for `dir`: the marker is
/// missing or was written for another path.
fn acl_grant_needed(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join(ACL_MARKER))
        .map(|stamp| stamp != dir.to_string_lossy())
        .unwrap_or(true)
}

/// Point the WebView2 loader at the bundled runtime when nothing else is
/// available. Call before the Tauri app is built.
#[cfg(windows)]
pub fn use_bundled_runtime_if_needed() {
    if std::env::var_os(BROWSER_FOLDER_ENV).is_some() {
        return;
    }
    if tauri::webview_version().is_ok() {
        return;
    }
    let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().and_then(bundled_runtime))
    else {
        return;
    };
    if acl_grant_needed(&dir) {
        grant_app_container_access(&dir);
    }
    tracing::info!(path = %dir.display(), "no installed WebView2 runtime; using the bundled one");
    std::env::set_var(BROWSER_FOLDER_ENV, &dir);
}

/// `icacls <dir> /grant *S-1-15-2-2:(OI)(CI)(RX) *S-1-15-2-1:(OI)(CI)(RX)`:
/// inheritable read & execute for ALL RESTRICTED APPLICATION PACKAGES and
/// ALL APPLICATION PACKAGES, existing entries kept.
#[cfg(windows)]
fn grant_app_container_access(dir: &Path) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let icacls = PathBuf::from(system_root).join("System32").join("icacls.exe");
    let status = std::process::Command::new(icacls)
        .arg(dir)
        .args([
            "/grant",
            "*S-1-15-2-2:(OI)(CI)(RX)",
            "*S-1-15-2-1:(OI)(CI)(RX)",
            "/Q",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    match status {
        Ok(status) if status.success() => {
            if let Err(err) = std::fs::write(dir.join(ACL_MARKER), dir.to_string_lossy().as_bytes())
            {
                tracing::warn!(%err, "could not record the WebView2 ACL grant");
            }
        }
        Ok(status) => tracing::warn!(%status, "icacls failed on the bundled WebView2 runtime"),
        Err(err) => tracing::warn!(%err, "could not run icacls on the bundled WebView2 runtime"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_runtime_needs_the_browser_executable() {
        let root = std::env::temp_dir().join(format!("netcatty-wv2-{}", std::process::id()));
        let dir = root.join(BUNDLED_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(bundled_runtime(&root), None);
        std::fs::write(dir.join("msedgewebview2.exe"), b"").unwrap();
        assert_eq!(bundled_runtime(&root), Some(dir.clone()));

        assert!(acl_grant_needed(&dir));
        std::fs::write(dir.join(ACL_MARKER), "D:\\elsewhere\\WebView2").unwrap();
        assert!(acl_grant_needed(&dir), "a copied folder is granted again");
        std::fs::write(dir.join(ACL_MARKER), dir.to_string_lossy().as_bytes()).unwrap();
        assert!(!acl_grant_needed(&dir));
        let _ = std::fs::remove_dir_all(&root);
    }
}
