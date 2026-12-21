use std::path::Path;

use anyhow::{Context, Result, bail};
pub use oath::client::ClientApp;

pub const WARP_APP: ClientApp = ClientApp::new("warp", "WARP");

pub(crate) fn encode_uri_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

pub fn write_private_file_atomic(target: &Path, contents: &[u8]) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(target)
        && meta.file_type().is_symlink()
    {
        bail!("refusing to follow symlink at {}", target.display());
    }
    crate::server::common::persistence::atomic_write_private(target, contents)
        .with_context(|| format!("write private file {}", target.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_uri_component_escapes_reserved_bytes() {
        assert_eq!(encode_uri_component("abc-123._~"), "abc-123._~");
        assert_eq!(encode_uri_component("a/b?c=d&e=f"), "a%2Fb%3Fc%3Dd%26e%3Df");
    }

    #[test]
    fn write_private_file_atomic_writes_0600_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("secret.key");
        write_private_file_atomic(&target, b"top-secret\n").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"top-secret\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let real = dir.path().join("real.key");
            let link = dir.path().join("link.key");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(write_private_file_atomic(&link, b"nope").is_err());
            assert!(!real.exists());
        }
    }
}
