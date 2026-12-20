use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sigap_core::{ActionKind, FimConfig, Finding, Severity, Subject};
use sigap_store::{Store, Vault};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::baseline::{capture, BaselineScanner};
use crate::canary;
use crate::hash;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PendingKind {
    Access,
    Other,
    Created,
    Modified,
    Removed,
}

struct Pending {
    kind: PendingKind,
    first_seen: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FimCommand {
    Rescan,
    CaptureBaseline,
    DeployCanaries,
}

#[derive(Clone)]
pub struct FimController {
    tx: mpsc::Sender<FimCommand>,
}

impl FimController {
    pub async fn send(&self, command: FimCommand) -> bool {
        self.tx.send(command).await.is_ok()
    }

    pub async fn rescan(&self) -> bool {
        self.send(FimCommand::Rescan).await
    }

    pub async fn capture_baseline(&self) -> bool {
        self.send(FimCommand::CaptureBaseline).await
    }

    pub async fn deploy_canaries(&self) -> bool {
        self.send(FimCommand::DeployCanaries).await
    }
}

pub fn start(
    cfg: FimConfig,
    store: Arc<Store>,
    vault: Arc<Vault>,
    findings: mpsc::Sender<Finding>,
    cancel: CancellationToken,
) -> anyhow::Result<(FimController, JoinHandle<anyhow::Result<()>>)> {
    let scanner = Arc::new(BaselineScanner::new(&cfg)?);
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let controller = FimController { tx: cmd_tx };
    let handle = tokio::spawn(run(cfg, store, vault, scanner, findings, cmd_rx, cancel));
    Ok((controller, handle))
}

async fn run(
    cfg: FimConfig,
    store: Arc<Store>,
    vault: Arc<Vault>,
    scanner: Arc<BaselineScanner>,
    findings: mpsc::Sender<Finding>,
    mut commands: mpsc::Receiver<FimCommand>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let mut canary_set: HashSet<PathBuf> = canary::paths(&store).into_iter().collect();

    // Deploy decoys before the baseline and watcher start so their creation is
    // not reported as suspicious activity.
    if cfg.enabled && !cfg.canary_dirs.is_empty() {
        match canary::deploy(&store, &cfg) {
            Ok(created) if !created.is_empty() => {
                canary_set = canary::paths(&store).into_iter().collect();
                send_system(
                    &findings,
                    "File umpan dibuat",
                    format!("{} canary aktif.", created.len()),
                    "fim-canary-created",
                )
                .await;
            }
            Ok(_) => {}
            Err(err) => tracing::warn!(error = %err, "cannot deploy canaries"),
        }
    }

    let (raw_tx, mut raw_rx) = mpsc::unbounded_channel();
    let mut watcher: Option<RecommendedWatcher> = None;

    if cfg.enabled && cfg.auto_baseline && store.baseline_all()?.is_empty() {
        let store_task = store.clone();
        let vault_task = vault.clone();
        let scanner_task = scanner.clone();
        match tokio::task::spawn_blocking(move || capture(&store_task, &vault_task, &scanner_task))
            .await
        {
            Ok(Ok(count)) => {
                send_system(
                    &findings,
                    "Baseline FIM awal selesai",
                    format!("{count} file dicatat sebagai baseline."),
                    "fim-baseline-initial",
                )
                .await;
            }
            Ok(Err(err)) => tracing::error!(error = %err, "auto baseline failed"),
            Err(err) => tracing::error!(error = %err, "auto baseline task failed"),
        }
    }

    if cfg.enabled {
        let sender = raw_tx.clone();
        match notify::recommended_watcher(move |result: notify::Result<Event>| {
            let _ = sender.send(result);
        }) {
            Ok(mut created) => {
                for root in scanner.roots() {
                    if let Err(err) = created.watch(root, RecursiveMode::Recursive) {
                        tracing::warn!(root = %root.display(), error = %err, "cannot watch FIM root");
                    }
                }
                watcher = Some(created);
            }
            Err(err) => tracing::error!(error = %err, "cannot create FIM watcher"),
        }
    } else {
        tracing::info!("FIM disabled; commands still available");
    }

    let mut pending: HashMap<PathBuf, Pending> = HashMap::new();
    let mut changed_times: VecDeque<Instant> = VecDeque::new();
    let mut recent_paths: VecDeque<String> = VecDeque::new();
    let mut held: Vec<(Instant, Finding)> = Vec::new();
    let mut burst_until: Option<Instant> = None;
    const HOLD: Duration = Duration::from_secs(3);
    let debounce = Duration::from_millis(cfg.debounce_ms);
    let burst_window = Duration::from_secs(cfg.burst_window_secs.max(1));
    let burst_threshold = cfg.burst_files as usize;
    let mut flush = tokio::time::interval(Duration::from_millis(250));
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            command = commands.recv() => {
                match command {
                    Some(FimCommand::CaptureBaseline) => {
                        let store_task = store.clone();
                        let vault_task = vault.clone();
                        let scanner_task = scanner.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            capture(&store_task, &vault_task, &scanner_task)
                        }).await;
                        match result {
                            Ok(Ok(count)) => send_system(
                                &findings,
                                "Baseline FIM diperbarui",
                                format!("{count} file diterima sebagai baseline baru."),
                                "fim-baseline-captured",
                            ).await,
                            Ok(Err(err)) => send_system(
                                &findings,
                                "Baseline FIM gagal",
                                err.to_string(),
                                "fim-baseline-failed",
                            ).await,
                            Err(err) => send_system(
                                &findings,
                                "Baseline FIM gagal",
                                err.to_string(),
                                "fim-baseline-failed",
                            ).await,
                        }
                        canary_set = canary::paths(&store).into_iter().collect();
                    }
                    Some(FimCommand::Rescan) => {
                        let store_task = store.clone();
                        let scanner_task = scanner.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            scanner_task.scan_changes(&store_task)
                        }).await;
                        match result {
                            Ok(found) => {
                                let count = found.len();
                                for finding in found {
                                    let _ = findings.send(finding).await;
                                }
                                send_system(
                                    &findings,
                                    "Rescan FIM selesai",
                                    format!("{count} perbedaan ditemukan."),
                                    "fim-rescan",
                                ).await;
                            }
                            Err(err) => tracing::error!(error = %err, "FIM rescan failed"),
                        }
                    }
                    Some(FimCommand::DeployCanaries) => {
                        match canary::deploy(&store, &cfg) {
                            Ok(created) => {
                                canary_set = canary::paths(&store).into_iter().collect();
                                send_system(
                                    &findings,
                                    "File umpan dibuat",
                                    format!("{} canary baru aktif.", created.len()),
                                    "fim-canary-created",
                                ).await;
                            }
                            Err(err) => send_system(
                                &findings,
                                "Gagal membuat canary",
                                err.to_string(),
                                "fim-canary-failed",
                            ).await,
                        }
                    }
                    None => {}
                }
            }
            raw = raw_rx.recv() => {
                match raw {
                    Some(Ok(event)) => {
                        ingest_event(
                            event,
                            &mut pending,
                            &canary_set,
                            &scanner,
                            &findings,
                        ).await;
                    }
                    Some(Err(err)) => tracing::warn!(error = %err, "FIM watcher error"),
                    None => {}
                }
            }
            _ = flush.tick() => {
                let due: Vec<PathBuf> = pending
                    .iter()
                    .filter(|(_, value)| value.first_seen.elapsed() >= debounce)
                    .map(|(path, _)| path.clone())
                    .take(100)
                    .collect();
                for path in due {
                    let Some(entry) = pending.remove(&path) else { continue; };
                    let canonical = path.clone();
                    let Some(finding) = process_path(
                        &path,
                        entry.kind,
                        &store,
                        &vault,
                        &scanner,
                        &canary_set,
                    ).await else {
                        continue;
                    };

                    changed_times.push_back(Instant::now());
                    while changed_times
                        .front()
                        .is_some_and(|front| front.elapsed() > burst_window)
                    {
                        changed_times.pop_front();
                    }
                    recent_paths.push_back(canonical.display().to_string());
                    if recent_paths.len() > 20 {
                        recent_paths.pop_front();
                    }

                    let now = Instant::now();
                    let burst_active = burst_until.is_some_and(|until| until > now);
                    if changed_times.len() >= burst_threshold && !burst_active {
                        burst_until = Some(now + Duration::from_secs(60));
                        let sample: Vec<String> = recent_paths.iter().cloned().collect();
                        let burst = Finding::new(
                            "fim",
                            Severity::Critical,
                            92,
                            "Ledakan perubahan file (kemungkinan ransomware)",
                            format!(
                                "{} file berubah dalam {} detik.",
                                changed_times.len(),
                                burst_window.as_secs()
                            ),
                            Subject::Host,
                            serde_json::json!({
                                "count": changed_times.len(),
                                "window_secs": burst_window.as_secs(),
                                "sample": sample,
                            }),
                            "fim-burst",
                            Utc::now(),
                        );
                        // Replace the buffered individual alerts with one burst.
                        held.clear();
                        let _ = findings.send(burst).await;
                        changed_times.clear();
                        continue;
                    }

                    if burst_active && finding.severity < Severity::Critical {
                        continue;
                    }
                    if finding.severity >= Severity::Critical {
                        let _ = findings.send(finding).await;
                    } else {
                        held.push((Instant::now(), finding));
                    }
                }

                if !burst_until.is_some_and(|until| until > Instant::now()) {
                    let mut index = 0;
                    while index < held.len() {
                        if held[index].0.elapsed() >= HOLD {
                            let (_, finding) = held.remove(index);
                            let _ = findings.send(finding).await;
                        } else {
                            index += 1;
                        }
                    }
                    while held.len() > 500 {
                        let (_, finding) = held.remove(0);
                        let _ = findings.send(finding).await;
                    }
                }
            }
        }
    }

    drop(watcher);
    tracing::info!("FIM engine stopped");
    Ok(())
}

async fn ingest_event(
    event: Event,
    pending: &mut HashMap<PathBuf, Pending>,
    canary_set: &HashSet<PathBuf>,
    scanner: &BaselineScanner,
    findings: &mpsc::Sender<Finding>,
) {
    let kind = match event.kind {
        EventKind::Access(_) => PendingKind::Access,
        EventKind::Create(_) => PendingKind::Created,
        EventKind::Modify(_) => PendingKind::Modified,
        EventKind::Remove(_) => PendingKind::Removed,
        _ => PendingKind::Other,
    };

    for path in event.paths {
        if scanner.is_excluded(&path) {
            continue;
        }
        if kind == PendingKind::Access {
            if canary_set.contains(&path) {
                let finding = Finding::new(
                    "fim",
                    Severity::Critical,
                    95,
                    "Canary file dibaca",
                    format!("{} dibaca oleh proses tak dikenal.", path.display()),
                    Subject::Path(path.display().to_string()),
                    serde_json::json!({"path": path.display().to_string(), "event": "access"}),
                    format!("canary:{}", path.display()),
                    Utc::now(),
                );
                let _ = findings.send(finding).await;
            }
            continue;
        }
        if path.is_dir() {
            continue;
        }
        pending
            .entry(path)
            .and_modify(|value| {
                if kind > value.kind {
                    value.kind = kind;
                }
            })
            .or_insert(Pending {
                kind,
                first_seen: Instant::now(),
            });
    }
}

async fn process_path(
    path: &Path,
    kind: PendingKind,
    store: &Store,
    vault: &Vault,
    scanner: &BaselineScanner,
    canary_set: &HashSet<PathBuf>,
) -> Option<Finding> {
    let path_text = path.display().to_string();
    let baseline = store.baseline_get(&path_text).ok().flatten();
    let is_canary = canary_set.contains(path);
    let critical = hash::is_critical_path(&path_text);

    if is_canary {
        return Some(Finding::new(
            "fim",
            Severity::Critical,
            95,
            "Canary file disentuh",
            format!("{} mengalami perubahan ({:?}).", path_text, kind),
            Subject::Path(path_text.clone()),
            serde_json::json!({"path": path_text, "event": format!("{kind:?}")}),
            format!("canary:{}", path.display()),
            Utc::now(),
        ));
    }

    let metadata = std::fs::symlink_metadata(path).ok();
    if metadata.is_none() {
        let previous = baseline?;
        let severity = if critical {
            Severity::Critical
        } else {
            Severity::High
        };
        let has_vault = vault.latest_for(&path_text).ok().flatten().is_some();
        let mut finding = Finding::new(
            "fim",
            severity,
            88,
            "File termonitor hilang",
            format!("{} dihapus atau di-rename.", path_text),
            Subject::Path(path_text.clone()),
            serde_json::json!({
                "path": path_text,
                "old_sha256": previous.sha256,
                "event": "removed",
                "vault_available": has_vault,
            }),
            format!("fim-missing:{}", path.display()),
            Utc::now(),
        );
        if has_vault {
            finding = finding.with_action(ActionKind::RestoreFile {
                path: path_text,
                sha256: Some(previous.sha256),
            });
        }
        return Some(finding);
    }

    let (sha, meta) = match hash::hash_file(path, scanner.max_bytes()) {
        Ok(value) => value,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "FIM hash skipped");
            return None;
        }
    };

    match baseline {
        None => {
            let severity = if critical {
                Severity::High
            } else {
                Severity::Medium
            };
            Some(
                Finding::new(
                    "fim",
                    severity,
                    78,
                    "File baru di area termonitor",
                    format!("{} muncul dan belum ada di baseline.", path_text),
                    Subject::Path(path_text.clone()),
                    serde_json::json!({
                        "path": path_text,
                        "new_sha256": sha,
                        "event": format!("{kind:?}"),
                    }),
                    format!("fim-new:{}:{}", path.display(), sha),
                    Utc::now(),
                )
                .with_action(ActionKind::AcceptBaseline { path: path_text }),
            )
        }
        Some(previous) if previous.sha256 != sha => {
            let severity = if critical {
                Severity::Critical
            } else {
                Severity::High
            };
            let has_vault = vault.latest_for(&path_text).ok().flatten().is_some();
            let mut finding = Finding::new(
                "fim",
                severity,
                90,
                "File termonitor berubah",
                format!(
                    "{} berubah ({} -> {}).",
                    path_text,
                    short(&previous.sha256),
                    short(&sha)
                ),
                Subject::Path(path_text.clone()),
                serde_json::json!({
                    "path": path_text,
                    "old_sha256": previous.sha256,
                    "new_sha256": sha,
                    "event": format!("{kind:?}"),
                    "vault_available": has_vault,
                }),
                format!("fim:{}:{}", path.display(), sha),
                Utc::now(),
            );
            if has_vault {
                finding = finding.with_action(ActionKind::RestoreFile {
                    path: path_text,
                    sha256: Some(previous.sha256),
                });
            }
            Some(finding)
        }
        Some(previous) if previous.mode != meta.mode || previous.owner_uid != meta.owner_uid => {
            Some(Finding::new(
                "fim",
                Severity::Medium,
                70,
                "Metadata file berubah",
                format!(
                    "{}: mode {} -> {}, owner {} -> {}.",
                    path_text, previous.mode, meta.mode, previous.owner_uid, meta.owner_uid
                ),
                Subject::Path(path_text.clone()),
                serde_json::json!({
                    "path": path_text,
                    "old_mode": previous.mode,
                    "new_mode": meta.mode,
                    "old_uid": previous.owner_uid,
                    "new_uid": meta.owner_uid,
                }),
                format!(
                    "fim-meta:{}:{}:{}",
                    path.display(),
                    meta.mode,
                    meta.owner_uid
                ),
                Utc::now(),
            ))
        }
        _ => None,
    }
}

async fn send_system(findings: &mpsc::Sender<Finding>, title: &str, detail: String, dedup: &str) {
    let finding = Finding::new(
        "fim",
        Severity::Info,
        100,
        title,
        detail,
        Subject::Host,
        serde_json::json!({}),
        dedup,
        Utc::now(),
    );
    let _ = findings.send(finding).await;
}

fn short(hash: &str) -> String {
    hash.chars().take(12).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn wait_for_file(path: &Path) {
        for _ in 0..50 {
            if path.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[tokio::test]
    async fn detects_modified_file() {
        let dir = tempfile::tempdir().unwrap();
        let watch = dir.path().join("watch");
        fs::create_dir_all(&watch).unwrap();
        let file = watch.join("a.conf");
        fs::write(&file, b"one").unwrap();

        let store = Arc::new(Store::open(dir.path().join("db")).unwrap());
        let vault = Arc::new(Vault::new(dir.path().join("vault"), store.clone(), 4096, 3).unwrap());
        let cfg = FimConfig {
            enabled: true,
            roots: vec![watch.display().to_string()],
            auto_baseline: true,
            debounce_ms: 100,
            ..Default::default()
        };
        let (tx, mut rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let (_controller, handle) = start(cfg, store, vault, tx, cancel.clone()).unwrap();
        wait_for_file(&dir.path().join("db"));
        tokio::time::sleep(Duration::from_millis(500)).await;

        fs::write(&file, b"two").unwrap();
        let finding = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let item = rx.recv().await.expect("channel closed");
                if item.detector == "fim" && item.title.contains("berubah") {
                    return item;
                }
            }
        })
        .await
        .expect("timed out");

        assert!(matches!(finding.subject, Subject::Path(_)));
        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
}
