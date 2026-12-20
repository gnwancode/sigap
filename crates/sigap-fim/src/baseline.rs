use std::collections::HashSet;
use std::path::{Path, PathBuf};

use globset::{Glob, GlobSet, GlobSetBuilder};
use sigap_core::FimConfig;
use sigap_store::{BaselineRecord, Store, Vault};
use walkdir::{DirEntry, WalkDir};

use crate::hash;

const DEFAULT_EXCLUDES: &[&str] = &[
    "**/.git/**",
    "**/node_modules/**",
    "**/__pycache__/**",
    "**/*.swp",
    "**/*.tmp",
    "**/*.pid",
    "**/*.sock",
];

pub struct BaselineScanner {
    roots: Vec<PathBuf>,
    excludes: GlobSet,
    max_bytes: u64,
    vault_paths: Vec<String>,
}

impl BaselineScanner {
    pub fn new(cfg: &FimConfig) -> anyhow::Result<Self> {
        let mut builder = GlobSetBuilder::new();
        for pattern in DEFAULT_EXCLUDES
            .iter()
            .copied()
            .chain(cfg.exclude.iter().map(String::as_str))
        {
            if let Ok(glob) = Glob::new(pattern) {
                builder.add(glob);
            }
        }
        let excludes = builder.build()?;
        Ok(Self {
            roots: cfg.roots.iter().map(PathBuf::from).collect(),
            excludes,
            max_bytes: cfg.max_file_size_mb.saturating_mul(1024 * 1024),
            vault_paths: cfg.vault_paths.clone(),
        })
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn vault_paths(&self) -> &[String] {
        &self.vault_paths
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        if self.excludes.is_match(path) {
            return true;
        }
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| self.excludes.is_match(name))
    }

    /// Blocking full scan. Returns the current baseline for every eligible file.
    pub fn scan(&self) -> Vec<BaselineRecord> {
        let mut records = Vec::new();
        for root in &self.roots {
            if !root.exists() {
                tracing::warn!(root = %root.display(), "FIM root does not exist");
                continue;
            }
            let walker = WalkDir::new(root)
                .follow_links(false)
                .into_iter()
                .filter_entry(|entry| !self.is_excluded(entry.path()));
            for entry in walker.filter_map(Result::ok) {
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path();
                match hash::hash_file(path, self.max_bytes) {
                    Ok((sha, meta)) => records.push(hash::baseline_from(path, sha, meta)),
                    Err(err) => {
                        tracing::debug!(path = %path.display(), error = %err, "skipping file");
                    }
                }
            }
        }
        records
    }

    pub fn scan_changes(&self, store: &Store) -> Vec<sigap_core::Finding> {
        use chrono::Utc;
        use sigap_core::{Finding, Severity, Subject};

        let mut findings = Vec::new();
        let mut seen = HashSet::new();

        for record in self.scan() {
            seen.insert(record.path.clone());
            let path = PathBuf::from(&record.path);
            match store.baseline_get(&record.path) {
                Ok(Some(previous)) if previous.sha256 != record.sha256 => {
                    let severity = if hash::is_critical_path(&record.path) {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    findings.push(
                        Finding::new(
                            "fim",
                            severity,
                            90,
                            "File berubah sejak baseline",
                            format!(
                                "{} berubah. Baseline {} -> sekarang {}.",
                                record.path,
                                short(&previous.sha256),
                                short(&record.sha256)
                            ),
                            Subject::Path(record.path.clone()),
                            serde_json::json!({
                                "path": record.path,
                                "old_sha256": previous.sha256,
                                "new_sha256": record.sha256,
                                "source": "rescan",
                            }),
                            format!("fim:{}:{}", record.path, record.sha256),
                            Utc::now(),
                        )
                        .with_action(sigap_core::ActionKind::RestoreFile {
                            path: record.path.clone(),
                            sha256: Some(previous.sha256),
                        }),
                    );
                }
                Ok(None) => {
                    findings.push(
                        Finding::new(
                            "fim",
                            if hash::is_critical_path(&record.path) {
                                Severity::High
                            } else {
                                Severity::Medium
                            },
                            75,
                            "File baru di area termonitor",
                            format!("{} belum ada di baseline.", record.path),
                            Subject::Path(record.path.clone()),
                            serde_json::json!({
                                "path": record.path,
                                "new_sha256": record.sha256,
                                "source": "rescan",
                            }),
                            format!("fim-new:{}:{}", record.path, record.sha256),
                            Utc::now(),
                        )
                        .with_action(
                            sigap_core::ActionKind::AcceptBaseline {
                                path: record.path.clone(),
                            },
                        ),
                    );
                }
                _ => {}
            }
            let _ = path;
        }

        for previous in store.baseline_all().unwrap_or_default() {
            if seen.contains(&previous.path) {
                continue;
            }
            if self
                .roots
                .iter()
                .any(|root| previous.path.starts_with(&root.display().to_string()))
            {
                findings.push(Finding::new(
                    "fim",
                    Severity::High,
                    85,
                    "File baseline hilang",
                    format!("{} tidak ditemukan lagi.", previous.path),
                    Subject::Path(previous.path.clone()),
                    serde_json::json!({"path": previous.path, "old_sha256": previous.sha256}),
                    format!("fim-missing:{}", previous.path),
                    Utc::now(),
                ));
            }
        }

        findings
    }
}

fn short(hash: &str) -> String {
    hash.chars().take(12).collect()
}

/// Capture or refresh the baseline. Missing entries under configured roots are
/// removed so the accepted state is authoritative.
pub fn capture(store: &Store, vault: &Vault, scanner: &BaselineScanner) -> anyhow::Result<usize> {
    let records = scanner.scan();
    let seen: HashSet<&str> = records.iter().map(|r| r.path.as_str()).collect();

    for old in store.baseline_all()? {
        if scanner
            .roots()
            .iter()
            .any(|root| Path::new(&old.path).starts_with(root))
            && !seen.contains(old.path.as_str())
        {
            let _ = store.baseline_remove(&old.path);
        }
    }

    store.baseline_put_batch(&records)?;

    for pattern in scanner.vault_paths() {
        capture_vault_path(vault, scanner, pattern);
    }

    Ok(records.len())
}

fn capture_vault_path(vault: &Vault, scanner: &BaselineScanner, pattern: &str) {
    let is_glob = pattern.contains('*') || pattern.contains('?') || pattern.contains('[');
    if !is_glob {
        let path = PathBuf::from(pattern);
        if path.is_file() {
            if let Err(err) = vault.put_file(&path, "config", Some("baseline")) {
                tracing::warn!(path = %path.display(), error = %err, "vault capture failed");
            }
        }
        return;
    }

    let Ok(glob) = Glob::new(pattern) else {
        return;
    };
    let matcher = glob.compile_matcher();
    let mut matches = 0usize;
    for root in scanner.roots() {
        let walker = WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| !scanner.is_excluded(entry.path()));
        for entry in walker.filter_map(Result::ok) {
            if matches >= 200 {
                return;
            }
            if entry.file_type().is_file()
                && matcher.is_match(entry.path())
                && vault
                    .put_file(entry.path(), "config", Some("baseline"))
                    .is_ok()
            {
                matches += 1;
            }
        }
    }
}

#[allow(dead_code)]
fn is_hidden(entry: &DirEntry) -> bool {
    entry
        .file_name()
        .to_str()
        .is_some_and(|name| name.starts_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigap_store::Store;
    use std::sync::Arc;

    fn config(dir: &Path) -> FimConfig {
        FimConfig {
            enabled: true,
            roots: vec![dir.display().to_string()],
            exclude: vec!["**/*.log".into()],
            ..Default::default()
        }
    }

    #[test]
    fn captures_baseline_and_detects_change() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.conf"), b"one").unwrap();
        std::fs::write(root.join("skip.log"), b"log").unwrap();
        let cfg = config(&root);
        let scanner = BaselineScanner::new(&cfg).unwrap();
        let store = Store::open(dir.path().join("db")).unwrap();
        let vault = Vault::new(
            dir.path().join("vault"),
            Arc::new(Store::open(dir.path().join("v2")).unwrap()),
            1024,
            2,
        )
        .unwrap();

        assert_eq!(capture(&store, &vault, &scanner).unwrap(), 1);

        std::fs::write(root.join("a.conf"), b"two").unwrap();
        let findings = scanner.scan_changes(&store);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].subject.label(),
            root.join("a.conf").display().to_string()
        );
    }

    #[test]
    fn detects_new_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("keep.conf"), b"x").unwrap();
        let cfg = config(&root);
        let scanner = BaselineScanner::new(&cfg).unwrap();
        let store = Store::open(dir.path().join("db")).unwrap();
        let vault = Vault::new(
            dir.path().join("vault"),
            Arc::new(Store::open(dir.path().join("v2")).unwrap()),
            1024,
            2,
        )
        .unwrap();
        capture(&store, &vault, &scanner).unwrap();

        std::fs::write(root.join("new.conf"), b"y").unwrap();
        std::fs::remove_file(root.join("keep.conf")).unwrap();
        let findings = scanner.scan_changes(&store);
        assert_eq!(findings.len(), 2);
    }
}
