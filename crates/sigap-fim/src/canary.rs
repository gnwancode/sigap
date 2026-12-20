use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Utc;
use sha2::{Digest, Sha256};
use sigap_core::FimConfig;
use sigap_store::{CanaryRecord, Store};

const PER_DIR: usize = 3;

pub fn deploy(store: &Store, cfg: &FimConfig) -> anyhow::Result<Vec<CanaryRecord>> {
    let mut created = Vec::new();
    for dir in &cfg.canary_dirs {
        created.extend(create_in(store, Path::new(dir), PER_DIR)?);
    }
    Ok(created)
}

pub fn create_in(store: &Store, dir: &Path, count: usize) -> anyhow::Result<Vec<CanaryRecord>> {
    fs::create_dir_all(dir)?;
    let existing = store
        .canary_list()?
        .into_iter()
        .filter(|record| PathBuf::from(&record.path).starts_with(dir))
        .count();
    let mut out = Vec::new();
    for index in existing..count {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = dir.join(format!("sigap-canary-{stamp}-{index}.txt"));
        let content = format!(
            "SIGAP CANARY\nThis file is a decoy. Any access is reported to the operator.\nid={stamp}-{index}\n"
        );
        fs::write(&path, &content)?;
        let sha256 = hex::encode(Sha256::digest(content.as_bytes()));
        let record = CanaryRecord {
            path: path.display().to_string(),
            sha256,
            kind: "canary".into(),
            created_at: Utc::now(),
        };
        store.canary_add(&record)?;
        out.push(record);
    }
    Ok(out)
}

pub fn paths(store: &Store) -> Vec<PathBuf> {
    store
        .canary_list()
        .unwrap_or_default()
        .into_iter()
        .map(|record| PathBuf::from(record.path))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigap_store::Store;

    #[test]
    fn creates_canaries_per_directory() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("db")).unwrap();
        let target = dir.path().join("docs");
        let created = create_in(&store, &target, 3).unwrap();
        assert_eq!(created.len(), 3);
        for record in &created {
            assert!(Path::new(&record.path).is_file());
            assert_eq!(record.sha256.len(), 64);
        }
        // Second call is idempotent for the same directory.
        assert!(create_in(&store, &target, 3).unwrap().is_empty());
        assert_eq!(store.canary_list().unwrap().len(), 3);
    }
}
