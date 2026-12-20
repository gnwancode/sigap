use std::fs;
use std::path::Path;

use chrono::Utc;
use sha2::{Digest, Sha256};
use sigap_store::BaselineRecord;

#[derive(Debug, Clone)]
pub struct FileMeta {
    pub size: u64,
    pub mode: u32,
    pub owner_uid: u32,
}

pub fn hash_file(path: &Path, max_bytes: u64) -> std::io::Result<(String, FileMeta)> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds hash size limit",
        ));
    }
    let bytes = fs::read(path)?;
    let sha = hex::encode(Sha256::digest(&bytes));
    Ok((
        sha,
        FileMeta {
            size: meta.len(),
            mode: file_mode(&meta),
            owner_uid: file_uid(&meta),
        },
    ))
}

pub fn baseline_from(path: &Path, sha256: String, meta: FileMeta) -> BaselineRecord {
    BaselineRecord {
        path: path.display().to_string(),
        sha256,
        size: meta.size,
        updated_at: Utc::now(),
        mode: meta.mode,
        owner_uid: meta.owner_uid,
    }
}

#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    meta.mode()
}

#[cfg(not(unix))]
fn file_mode(_meta: &fs::Metadata) -> u32 {
    0
}

#[cfg(unix)]
fn file_uid(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    meta.uid()
}

#[cfg(not(unix))]
fn file_uid(_meta: &fs::Metadata) -> u32 {
    0
}

/// Severity heuristic for a changed path.
pub fn is_critical_path(path: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "authorized_keys",
        "sudoers",
        "sshd_config",
        "systemd/system",
        "systemd/user",
        "/etc/cron",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers.d",
        "/etc/pam.d",
        "/etc/ld.so.preload",
        "/root/.ssh",
    ];
    NEEDLES.iter().any(|needle| path.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_reports_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        fs::write(&file, b"hello").unwrap();
        let (sha, meta) = hash_file(&file, 1024).unwrap();
        assert_eq!(sha.len(), 64);
        assert_eq!(meta.size, 5);
    }

    #[test]
    fn rejects_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("big.bin");
        fs::write(&file, vec![0u8; 64]).unwrap();
        assert!(hash_file(&file, 8).is_err());
    }

    #[test]
    fn flags_critical_paths() {
        assert!(is_critical_path("/etc/ssh/sshd_config"));
        assert!(is_critical_path("/root/.ssh/authorized_keys"));
        assert!(is_critical_path("/etc/sudoers"));
        assert!(!is_critical_path("/var/www/index.html"));
    }
}
