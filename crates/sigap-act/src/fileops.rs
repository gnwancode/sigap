use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context};
use chrono::Utc;
use sha2::{Digest, Sha256};
use sigap_store::{BaselineRecord, Store, Vault};

/// Reject relative paths, traversal, and anything outside the configured roots.
pub fn ensure_under_roots(path: &Path, roots: &[PathBuf]) -> anyhow::Result<PathBuf> {
    if !path.is_absolute() {
        bail!("path harus absolut");
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("path traversal ditolak");
    }
    let resolved = if path.exists() {
        path.canonicalize()?
    } else {
        let parent = path.parent().context("path tanpa parent")?;
        let name = path.file_name().context("path tanpa nama file")?;
        parent.canonicalize()?.join(name)
    };
    let allowed = roots.iter().any(|root| {
        let root = root.canonicalize().unwrap_or_else(|_| root.clone());
        resolved.starts_with(root)
    });
    if !allowed {
        bail!("path di luar root yang diizinkan");
    }
    Ok(resolved)
}

pub fn quarantine(
    vault: &Vault,
    path: &Path,
    expected_sha: Option<&str>,
) -> anyhow::Result<String> {
    let bytes =
        fs::read(path).with_context(|| format!("tidak dapat membaca {}", path.display()))?;
    if let Some(expected) = expected_sha {
        let actual = hex::encode(Sha256::digest(&bytes));
        if actual != expected {
            bail!("hash file tidak cocok; file berubah sebelum dikarantina");
        }
    }
    let record = vault.put_bytes(
        &path.display().to_string(),
        &bytes,
        "quarantine",
        Some("file quarantine"),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o000))?;
    }
    Ok(record.sha256)
}

pub fn restore(
    vault: &Vault,
    path: &Path,
    sha256: Option<&str>,
) -> anyhow::Result<(String, usize)> {
    let record = match sha256 {
        Some(sha) => {
            let record = vault
                .get_meta(sha)?
                .ok_or_else(|| anyhow::anyhow!("blob tidak ada di vault"))?;
            if record.origin_path != path.display().to_string() {
                bail!("blob berasal dari path lain");
            }
            record
        }
        None => vault
            .latest_for(&path.display().to_string())?
            .ok_or_else(|| anyhow::anyhow!("tidak ada versi tersimpan untuk path ini"))?,
    };
    let bytes = vault.read(&record.sha256)?;
    write_validated(path, &bytes)?;
    Ok((record.sha256, bytes.len()))
}

pub fn accept_baseline(store: &Store, path: &Path) -> anyhow::Result<BaselineRecord> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        bail!("bukan file biasa");
    }
    if meta.len() > 64 * 1024 * 1024 {
        bail!("file terlalu besar untuk baseline");
    }
    let bytes = fs::read(path)?;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let record = BaselineRecord {
        path: path.display().to_string(),
        sha256,
        size: meta.len(),
        updated_at: Utc::now(),
        mode: file_mode(&meta),
        owner_uid: file_uid(&meta),
    };
    store.baseline_put_batch(std::slice::from_ref(&record))?;
    Ok(record)
}

fn write_validated(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path.parent().context("path tanpa parent")?;
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .context("nama file tidak valid")?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".sigap-restore-{}-{stamp}", std::process::id()));

    {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    if let Ok(existing) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp, existing.permissions());
        preserve_owner(&tmp, &existing);
    } else {
        set_default_mode(&tmp)?;
    }

    if let Err(err) = validate_candidate(path, &tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }

    let _ = name;
    Ok(())
}

fn validate_candidate(path: &Path, candidate: &Path) -> anyhow::Result<()> {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    let parent = path
        .parent()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_default();

    if name.eq_ignore_ascii_case("sshd_config") {
        match Command::new("sshd")
            .args(["-t", "-f"])
            .arg(candidate)
            .status()
        {
            Ok(status) if status.success() => {}
            Ok(_) => bail!("validasi sshd_config gagal; perubahan dibatalkan"),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                bail!("validasi sshd_config gagal: binary sshd tidak ditemukan")
            }
            Err(err) => return Err(err.into()),
        }
    }

    if name.eq_ignore_ascii_case("sudoers") || parent.ends_with("sudoers.d") {
        match Command::new("visudo").arg("-cf").arg(candidate).status() {
            Ok(status) if status.success() => {}
            Ok(_) => bail!("validasi sudoers gagal; perubahan dibatalkan"),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                bail!("validasi sudoers gagal: binary visudo tidak ditemukan")
            }
            Err(err) => return Err(err.into()),
        }
    }

    Ok(())
}

#[cfg(unix)]
fn preserve_owner(path: &Path, existing: &fs::Metadata) {
    use std::ffi::CString;
    use std::os::unix::fs::MetadataExt;
    if let Ok(c_path) = CString::new(path.to_string_lossy().as_bytes()) {
        unsafe {
            libc::chown(c_path.as_ptr(), existing.uid(), existing.gid());
        }
    }
}

#[cfg(not(unix))]
fn preserve_owner(_path: &Path, _existing: &fs::Metadata) {}

#[cfg(unix)]
fn set_default_mode(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
}

#[cfg(not(unix))]
fn set_default_mode(_path: &Path) -> std::io::Result<()> {
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use sigap_store::Store;
    use std::sync::Arc;

    fn setup() -> (tempfile::TempDir, Arc<Store>, Vault, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("etc");
        std::fs::create_dir_all(&root).unwrap();
        let store = Arc::new(Store::open(dir.path().join("db")).unwrap());
        let vault = Vault::new(dir.path().join("vault"), store.clone(), 4096, 5).unwrap();
        (dir, store, vault, root)
    }

    #[test]
    fn quarantine_and_restore_roundtrip() {
        let (_dir, _store, vault, root) = setup();
        let file = root.join("app.conf");
        std::fs::write(&file, b"original").unwrap();
        let sha = quarantine(&vault, &file, None).unwrap();
        assert_eq!(sha.len(), 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0
            );
        }
        std::fs::remove_file(&file).unwrap();
        restore(&vault, &file, Some(&sha)).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"original");
    }

    #[test]
    fn rejects_traversal_and_outside_roots() {
        let (_dir, _store, _vault, root) = setup();
        assert!(ensure_under_roots(&root.join("../escape"), std::slice::from_ref(&root)).is_err());
        assert!(ensure_under_roots(Path::new("/etc/passwd"), &[root]).is_err());
    }

    #[test]
    fn accepts_baseline_update() {
        let (_dir, store, _vault, root) = setup();
        let file = root.join("a.conf");
        std::fs::write(&file, b"new").unwrap();
        let record = accept_baseline(&store, &file).unwrap();
        assert_eq!(record.size, 3);
        assert_eq!(
            store
                .baseline_get(&file.display().to_string())
                .unwrap()
                .unwrap()
                .sha256,
            record.sha256
        );
    }
}
