//! Content-addressed blob vault used for config rollback, file quarantine and
//! forensic snapshots. Metadata lives in redb; bytes live under a private
//! directory.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::{Store, StoreError, VaultRecord};
use chrono::Utc;
use sha2::{Digest, Sha256};
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("file is too large for the vault")]
    TooLarge,
    #[error("blob not found in vault")]
    NotFound,
    #[error("path is not a regular file")]
    NotAFile,
}

pub struct Vault {
    root: PathBuf,
    store: Arc<Store>,
    max_bytes: u64,
    keep_versions: u32,
}

impl Vault {
    pub fn new(
        root: impl AsRef<Path>,
        store: Arc<Store>,
        max_bytes: u64,
        keep_versions: u32,
    ) -> Result<Self, VaultError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("blobs"))?;
        set_dir_private(&root)?;
        Ok(Self {
            root,
            store,
            max_bytes,
            keep_versions: keep_versions.max(1),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blob_path(&self, sha256: &str) -> PathBuf {
        let prefix = sha256.get(..2).unwrap_or("00");
        self.root.join("blobs").join(prefix).join(sha256)
    }

    pub fn put_bytes(
        &self,
        origin_path: &str,
        bytes: &[u8],
        kind: &str,
        note: Option<&str>,
    ) -> Result<VaultRecord, VaultError> {
        if bytes.len() as u64 > self.max_bytes {
            return Err(VaultError::TooLarge);
        }
        let sha256 = hex::encode(Sha256::digest(bytes));
        let blob = self.blob_path(&sha256);
        if !blob.exists() {
            if let Some(parent) = blob.parent() {
                fs::create_dir_all(parent)?;
                set_dir_private(parent)?;
            }
            let tmp = blob.with_extension(format!("tmp-{}-{}", std::process::id(), rand_suffix()));
            {
                let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
                set_file_private(&file)?;
                file.write_all(bytes)?;
                file.sync_all()?;
            }
            fs::rename(&tmp, &blob)?;
        }

        let record = VaultRecord {
            sha256,
            size: bytes.len() as u64,
            origin_path: origin_path.to_string(),
            kind: kind.to_string(),
            created_at: Utc::now(),
            note: note.map(str::to_string),
        };
        self.store.vault_put_meta(&record)?;
        self.prune(origin_path)?;
        Ok(record)
    }

    pub fn put_file(
        &self,
        path: &Path,
        kind: &str,
        note: Option<&str>,
    ) -> Result<VaultRecord, VaultError> {
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            return Err(VaultError::NotAFile);
        }
        if meta.len() > self.max_bytes {
            return Err(VaultError::TooLarge);
        }
        let bytes = fs::read(path)?;
        self.put_bytes(&path.display().to_string(), &bytes, kind, note)
    }

    pub fn read(&self, sha256: &str) -> Result<Vec<u8>, VaultError> {
        let path = self.blob_path(sha256);
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(VaultError::NotFound),
            Err(err) => Err(err.into()),
        }
    }

    pub fn latest_for(&self, path: &str) -> Result<Option<VaultRecord>, VaultError> {
        Ok(self.store.vault_records_for_path(path)?.into_iter().next())
    }

    pub fn get_meta(&self, sha256: &str) -> Result<Option<VaultRecord>, VaultError> {
        Ok(self.store.vault_get_meta(sha256)?)
    }

    pub fn list(&self) -> Result<Vec<VaultRecord>, VaultError> {
        Ok(self.store.vault_list()?)
    }

    fn prune(&self, origin_path: &str) -> Result<(), VaultError> {
        let records = self.store.vault_records_for_path(origin_path)?;
        for old in records.into_iter().skip(self.keep_versions as usize) {
            let blob = self.blob_path(&old.sha256);
            self.store.vault_remove_meta(&old.sha256)?;
            let _ = fs::remove_file(blob);
        }
        Ok(())
    }
}

fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

#[cfg(unix)]
fn set_dir_private(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_dir_private(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_file_private(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_file_private(_file: &std::fs::File) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    #[test]
    fn stores_and_reads_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path().join("s.db")).unwrap());
        let vault = Vault::new(dir.path().join("vault"), store, 1024, 2).unwrap();
        let rec = vault
            .put_bytes("/etc/example.conf", b"hello world", "config", None)
            .unwrap();
        assert_eq!(rec.size, 11);
        assert_eq!(vault.read(&rec.sha256).unwrap(), b"hello world");
        assert_eq!(
            vault
                .latest_for("/etc/example.conf")
                .unwrap()
                .unwrap()
                .sha256,
            rec.sha256
        );
        assert_eq!(vault.list().unwrap().len(), 1);
    }

    #[test]
    fn rejects_large_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path().join("s.db")).unwrap());
        let vault = Vault::new(dir.path().join("vault"), store, 10, 2).unwrap();
        assert!(matches!(
            vault.put_bytes("/x", &[0u8; 32], "config", None),
            Err(VaultError::TooLarge)
        ));
    }

    #[test]
    fn keeps_bounded_versions() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path().join("s.db")).unwrap());
        let vault = Vault::new(dir.path().join("vault"), store, 1024, 2).unwrap();
        for i in 0..4 {
            vault
                .put_bytes(
                    "/etc/example.conf",
                    format!("v{i}").as_bytes(),
                    "config",
                    None,
                )
                .unwrap();
        }
        assert_eq!(vault.list().unwrap().len(), 2);
    }
}
