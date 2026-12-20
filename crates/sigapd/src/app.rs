use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, Utc};
use fs2::FileExt;
use ipnet::IpNet;
use sigap_act::actions::escalation_duration;
use sigap_act::{detect, ActionService, Firewall, RuntimeFlags};
use sigap_bot::{BotDeps, ConsoleNotifier};
use sigap_core::{
    ActionKind, ActionRequest, ApprovalManager, Config, Decision, Finding, NeverBan, Notifier,
    PolicyEngine, ResponseMode, Severity, Subject,
};
use sigap_detect::process::ProcessDetector;
use sigap_detect::{spawn_auth_source, AuthDetector, AuthEvent};
use sigap_fim::FimController;
use sigap_store::{AuditEntry, Store, StoredAuthEvent, Vault};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Fully wired agent. Construction performs no network or firewall mutation;
/// `run` starts detectors and the control plane.
pub struct App {
    pub cfg: Arc<Config>,
    pub store: Arc<Store>,
    pub policy: Arc<PolicyEngine>,
    pub actions: Arc<ActionService>,
    pub approvals: Arc<ApprovalManager>,
    pub detector: AuthDetector,
    pub notifier: Arc<dyn Notifier>,
    pub flags: Arc<RuntimeFlags>,
    pub started_at: DateTime<Utc>,
    pub fim: Option<FimController>,
    pub vault: Option<Arc<Vault>>,
    cancel: CancellationToken,
    external: Option<mpsc::Receiver<Finding>>,
    bot_task: Option<JoinHandle<()>>,
    _lock: LockGuard,
}

impl Drop for App {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl App {
    pub async fn build(cfg: Config) -> anyhow::Result<Self> {
        cfg.validate()?;
        let cfg = Arc::new(cfg);
        let store = Arc::new(
            Store::open(&cfg.store.path)
                .with_context(|| format!("cannot open store at {}", cfg.store.path))?,
        );
        let lock = LockGuard::acquire(store.path())?;

        let key_hex = load_or_create_key(&cfg, store.path())?;
        let approvals = Arc::new(ApprovalManager::from_key_hex(&key_hex)?);

        let mut never_ban = NeverBan::default();
        for (net, reason) in cfg.never_ban_nets()? {
            never_ban.add(net, reason);
        }
        for (net, reason) in builtin_protected_nets() {
            never_ban.add(net, reason);
        }
        let never_ban = Arc::new(never_ban);

        let mode = store
            .setting_get("mode")?
            .and_then(|s| ResponseMode::parse(&s))
            .unwrap_or(cfg.responder.mode);
        let dry_run = store
            .setting_get("dry_run")?
            .and_then(|s| s.parse::<bool>().ok())
            .unwrap_or(cfg.responder.dry_run);
        let paused = store
            .setting_get("paused")?
            .and_then(|s| s.parse::<bool>().ok())
            .unwrap_or(false);

        let flags = Arc::new(RuntimeFlags::new(dry_run, mode));
        flags.set_paused(paused);

        let firewall: Arc<dyn Firewall> = Arc::from(detect());
        tracing::info!(backend = %firewall.backend(), "firewall backend selected");

        let data_dir = store
            .path()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let vault = Arc::new(
            Vault::new(
                data_dir.join("vault"),
                store.clone(),
                cfg.fim.vault_max_file_mb.saturating_mul(1024 * 1024),
                cfg.fim.vault_keep_versions,
            )
            .context("cannot initialise vault")?,
        );

        let actions = Arc::new(
            ActionService::new(
                store.clone(),
                firewall,
                never_ban.clone(),
                flags.clone(),
                cfg.responder.protected_processes.clone(),
            )
            .with_file_ops(
                vault.clone(),
                allowed_file_roots(&cfg, &data_dir),
                cfg.process.auto_resume_secs,
            ),
        );

        let cancel = CancellationToken::new();
        let (external_tx, external_rx) = mpsc::channel::<Finding>(512);
        let fim_requested =
            cfg.fim.enabled || !cfg.fim.canary_dirs.is_empty() || !cfg.fim.trap_ports.is_empty();
        let fim = if fim_requested {
            let (controller, _handle) = sigap_fim::start(
                cfg.fim.clone(),
                store.clone(),
                vault.clone(),
                external_tx.clone(),
                cancel.clone(),
            )
            .context("cannot start FIM engine")?;
            Some(controller)
        } else {
            None
        };
        let _trap_handles = sigap_fim::trap::spawn_ports(
            cfg.fim.trap_ports.clone(),
            external_tx.clone(),
            cancel.clone(),
        );

        if cfg.process.enabled {
            let process_cfg = cfg.process.clone();
            let process_tx = external_tx.clone();
            let process_cancel = cancel.clone();
            tokio::spawn(async move {
                let mut detector = ProcessDetector::new();
                let mut tick =
                    tokio::time::interval(Duration::from_secs(process_cfg.interval_secs.max(2)));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = process_cancel.cancelled() => break,
                        _ = tick.tick() => {
                            for finding in detector.sample(&process_cfg) {
                                if process_tx.send(finding).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            });
        }

        let started_at = Utc::now();
        let (notifier, bot_task): (Arc<dyn Notifier>, Option<JoinHandle<()>>) =
            if cfg.telegram.enabled {
                let token = std::env::var(&cfg.telegram.token_env).map_err(|_| {
                    anyhow!(
                        "telegram.enabled=true but env {} is not set",
                        cfg.telegram.token_env
                    )
                })?;
                let mut deps = BotDeps::new(
                    cfg.clone(),
                    store.clone(),
                    actions.clone(),
                    approvals.clone(),
                    started_at,
                )
                .with_vault(vault.clone());
                if let Some(controller) = &fim {
                    deps = deps.with_fim(controller.clone());
                }
                let deps = Arc::new(deps);
                let (notifier, handle) = sigap_bot::start(deps, token).await?;
                (notifier, Some(handle))
            } else {
                tracing::warn!("telegram disabled; using console notifier");
                (Arc::new(ConsoleNotifier), None)
            };

        let detector = AuthDetector::new(cfg.auth.window_secs, cfg.auth.max_failures);
        let policy = Arc::new(PolicyEngine::new(
            never_ban.as_ref().clone(),
            chrono::Duration::seconds(cfg.responder.dedup_window_secs as i64),
            cfg.responder.max_findings_per_minute as usize,
        ));

        Ok(Self {
            cfg,
            store,
            policy,
            actions,
            approvals,
            detector,
            notifier,
            flags,
            started_at,
            fim,
            vault: Some(vault),
            cancel,
            external: Some(external_rx),
            bot_task,
            _lock: lock,
        })
    }

    pub async fn run(mut self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let cancel = self.cancel.clone();
        let linked = cancel.clone();
        tokio::spawn(async move {
            shutdown.cancelled().await;
            linked.cancel();
        });

        self.notifier
            .system(&format!(
                "Sigap aktif — mode={}, dry-run={}, firewall={}, fim={}, process={}",
                self.flags.mode().as_str(),
                self.flags.dry_run(),
                self.actions.firewall().backend(),
                if self.cfg.fim.enabled { "on" } else { "off" },
                if self.cfg.process.enabled {
                    "on"
                } else {
                    "off"
                }
            ))
            .await
            .ok();

        let (tx, mut rx) = mpsc::channel::<AuthEvent>(256);
        let mut auth_task = if self.cfg.auth.enabled {
            Some(spawn_auth_source(&self.cfg.auth, tx, cancel.clone())?)
        } else {
            None
        };

        let mut external = self
            .external
            .take()
            .context("external findings channel already consumed")?;

        let reaper = spawn_reaper(
            self.cfg.clone(),
            self.store.clone(),
            self.actions.clone(),
            self.notifier.clone(),
            cancel.clone(),
        );

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                event = rx.recv() => {
                    match event {
                        Some(event) => {
                            if let Err(err) = self.ingest_auth_event(event).await {
                                tracing::error!(error = %err, "failed to process auth event");
                            }
                        }
                        None => {
                            if !cancel.is_cancelled() {
                                tracing::warn!("auth source stream closed");
                            }
                            break;
                        }
                    }
                }
                finding = external.recv() => {
                    if let Some(finding) = finding {
                        if let Err(err) = self.handle_finding(finding).await {
                            tracing::error!(error = %err, "failed to process finding");
                        }
                    }
                }
            }
        }

        cancel.cancel();
        reaper.abort();
        if let Some(task) = auth_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        if let Some(task) = self.bot_task.take() {
            task.abort();
        }
        self.notifier.system("Sigap berhenti.").await.ok();
        Ok(())
    }

    /// Core auth pipeline. Exposed for integration tests.
    pub async fn ingest_auth_event(&mut self, event: AuthEvent) -> anyhow::Result<Option<Finding>> {
        if !self.cfg.auth.enabled {
            return Ok(None);
        }
        let stored = StoredAuthEvent {
            ts: event.ts,
            ip: event.ip,
            user: event.user.clone(),
            outcome: event.outcome.as_str().to_string(),
        };
        if let Err(err) = self.store.insert_auth_event(&stored) {
            tracing::warn!(error = %err, "cannot persist auth event");
        }
        let Some(finding) = self.detector.observe(&event) else {
            return Ok(None);
        };
        let emitted = self.handle_finding(finding.clone()).await?;
        Ok(if emitted { Some(finding) } else { None })
    }

    async fn handle_finding(&self, finding: Finding) -> anyhow::Result<bool> {
        if let Decision::Suppress(reason) = self.policy.evaluate(&finding, finding.created_at) {
            tracing::debug!(
                detector = %finding.detector,
                subject = %finding.subject,
                reason,
                "finding suppressed"
            );
            return Ok(false);
        }

        self.store.insert_finding(&finding)?;
        let actions = self.plan_actions(&finding)?;
        for action in &actions {
            self.store.insert_action(action)?;
        }

        if let Err(err) = self.notifier.finding(&finding, &actions).await {
            tracing::warn!(error = %err, "cannot deliver finding notification");
        }

        for mut action in actions {
            if action.requires_approval {
                continue;
            }
            let note = match self.actions.execute(&mut action).await {
                Ok(()) => action
                    .result
                    .clone()
                    .unwrap_or_else(|| "selesai".to_string()),
                Err(err) => format!("gagal: {err}"),
            };
            self.notifier.action_update(&action, &note).await.ok();
        }

        Ok(true)
    }

    fn plan_actions(&self, finding: &Finding) -> anyhow::Result<Vec<ActionRequest>> {
        if finding.severity == Severity::Info {
            return Ok(Vec::new());
        }
        let mode = self.flags.mode();
        if mode == ResponseMode::AlertOnly {
            return Ok(Vec::new());
        }
        let base_approval = match mode {
            ResponseMode::Confirm => true,
            ResponseMode::Auto => false,
            ResponseMode::Tiered => finding.severity >= Severity::High,
            ResponseMode::AlertOnly => true,
        };

        let mut candidates: Vec<(ActionKind, bool)> = Vec::new();

        if let Some(suggested) = &finding.suggested_action {
            let require = match suggested {
                ActionKind::FreezeProcess { .. } => {
                    !(self.cfg.process.auto_freeze
                        && finding.severity >= Severity::High
                        && mode != ResponseMode::Confirm)
                }
                ActionKind::RestoreFile { .. } | ActionKind::QuarantineFile { .. } => true,
                _ => base_approval,
            };
            candidates.push((suggested.clone(), require));
        }

        if finding.detector == "auth" {
            if let Subject::Ip(ip) = &finding.subject {
                let ip = *ip;
                if self.store.pending_ban_for(ip)?.is_none() {
                    let prior = self.store.ban_count(ip)?;
                    let duration = escalation_duration(&self.cfg.auth.escalation_secs, prior);
                    candidates.push((
                        ActionKind::BanIp {
                            ip,
                            duration_secs: duration,
                            reason: format!("{}: {}", finding.detector, finding.title),
                        },
                        base_approval,
                    ));
                }
            }
        }

        if finding.detector == "fim" {
            if let Subject::Path(path) = &finding.subject {
                if finding.severity >= Severity::High {
                    let path_exists = Path::new(path).exists();
                    if let Some(old) = finding
                        .evidence
                        .get("old_sha256")
                        .and_then(|value| value.as_str())
                    {
                        candidates.push((
                            ActionKind::RestoreFile {
                                path: path.clone(),
                                sha256: Some(old.to_string()),
                            },
                            true,
                        ));
                    }
                    if path_exists {
                        candidates.push((
                            ActionKind::AcceptBaseline { path: path.clone() },
                            mode != ResponseMode::Auto,
                        ));
                        let new = finding
                            .evidence
                            .get("new_sha256")
                            .and_then(|value| value.as_str())
                            .map(str::to_string);
                        candidates.push((
                            ActionKind::QuarantineFile {
                                path: path.clone(),
                                sha256: new,
                            },
                            true,
                        ));
                    }
                }
            }
        }

        let mut actions = Vec::new();
        let mut seen = HashSet::new();
        for (kind, requires_approval) in candidates {
            let key = serde_json::to_string(&kind)?;
            if !seen.insert(key) {
                continue;
            }
            if let ActionKind::BanIp { ip, .. } = &kind {
                if self.store.pending_ban_for(*ip)?.is_some() {
                    continue;
                }
            }
            if let Err(err) = self.actions.guard(&kind) {
                tracing::info!(target = %action_target(&kind), reason = %err, "action blocked by guard");
                self.store.append_audit(&AuditEntry {
                    ts: Utc::now(),
                    actor: finding.detector.clone(),
                    action: kind.type_name().to_string(),
                    target: action_target(&kind),
                    outcome: "suppressed".into(),
                    detail: err.to_string(),
                    prev_hash: String::new(),
                    hash: String::new(),
                })?;
                continue;
            }
            actions.push(ActionRequest::new(
                kind,
                Some(finding.id),
                format!("{}:{}", finding.detector, finding.severity.as_str()),
                chrono::Duration::seconds(self.cfg.responder.approval_ttl_secs as i64),
                requires_approval,
                self.flags.dry_run(),
                Utc::now(),
            ));
        }
        Ok(actions)
    }

    pub fn bot_handle(&self) -> Option<&JoinHandle<()>> {
        self.bot_task.as_ref()
    }
}

fn action_target(kind: &ActionKind) -> String {
    kind.target_ip()
        .map(|ip| ip.to_string())
        .or_else(|| kind.target_pid().map(|pid| format!("pid:{pid}")))
        .or_else(|| kind.target_path().map(str::to_string))
        .unwrap_or_else(|| "-".into())
}

fn spawn_reaper(
    cfg: Arc<Config>,
    store: Arc<Store>,
    actions: Arc<ActionService>,
    notifier: Arc<dyn Notifier>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        let mut anchor = tokio::time::interval(Duration::from_secs(300));
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {
                    match actions.reap_expired_bans().await {
                        Ok(reaped) if !reaped.is_empty() => {
                            tracing::info!(count = reaped.len(), "expired bans lifted");
                        }
                        Ok(_) => {}
                        Err(err) => tracing::warn!(error = %err, "ban reaper failed"),
                    }
                    match actions.reap_expired_frozen().await {
                        Ok(resumed) if !resumed.is_empty() => {
                            tracing::info!(count = resumed.len(), "frozen processes auto-resumed");
                        }
                        Ok(_) => {}
                        Err(err) => tracing::warn!(error = %err, "freeze reaper failed"),
                    }
                    let now = Utc::now();
                    let last_prune = store
                        .setting_get("last_prune_ts")
                        .ok()
                        .flatten()
                        .and_then(|value| value.parse::<i64>().ok())
                        .unwrap_or(0);
                    if now.timestamp().saturating_sub(last_prune) >= 3600 {
                        let cutoff = now
                            - chrono::Duration::days(cfg.auth.event_retention_days as i64);
                        match store.prune_auth_events(cutoff) {
                            Ok(removed) if removed > 0 => {
                                tracing::info!(removed, "pruned old auth events");
                            }
                            Ok(_) => {}
                            Err(err) => tracing::warn!(error = %err, "auth event prune failed"),
                        }
                        let _ = store.setting_set("last_prune_ts", &now.timestamp().to_string());
                    }
                }
                _ = anchor.tick() => {
                    let interval_secs = cfg
                        .audit
                        .anchor_interval_hours
                        .saturating_mul(3600)
                        .max(60);
                    let last_anchor = store
                        .setting_get("last_anchor_ts")
                        .ok()
                        .flatten()
                        .and_then(|value| value.parse::<i64>().ok())
                        .unwrap_or(0);
                    if Utc::now().timestamp().saturating_sub(last_anchor) < interval_secs as i64 {
                        continue;
                    }
                    match store.audit_head() {
                        Ok(meta) if meta.count > 0 => {
                            let text = format!(
                                "ANCHOR audit\nentri: {}\nhead: {}",
                                meta.count, meta.head
                            );
                            if notifier.system(&text).await.is_ok() {
                                let _ = store.setting_set(
                                    "last_anchor_ts",
                                    &Utc::now().timestamp().to_string(),
                                );
                            }
                        }
                        Ok(_) => {}
                        Err(err) => tracing::warn!(error = %err, "audit head read failed"),
                    }
                }
            }
        }
    })
}

fn allowed_file_roots(cfg: &Config, _data_dir: &Path) -> Vec<PathBuf> {
    if !cfg.fim.enabled {
        return Vec::new();
    }
    let mut roots = Vec::new();
    for raw in &cfg.fim.roots {
        let path = PathBuf::from(raw);
        if let Ok(canonical) = path.canonicalize() {
            if canonical.is_dir() {
                roots.push(canonical);
            }
        }
    }
    for raw in &cfg.fim.vault_paths {
        if raw.contains('*') || raw.contains('?') || raw.contains('[') {
            continue;
        }
        let path = PathBuf::from(raw);
        if let Some(parent) = path.parent() {
            if let Ok(canonical) = parent.canonicalize() {
                if canonical.is_dir() {
                    roots.push(canonical);
                }
            }
        }
    }
    roots.sort();
    roots.dedup();
    roots
}

struct LockGuard {
    _file: File,
}

impl LockGuard {
    fn acquire(db_path: &Path) -> anyhow::Result<Self> {
        let lock_path = db_path.with_extension("lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("cannot open lock file {}", lock_path.display()))?;
        file.try_lock_exclusive().with_context(|| {
            format!(
                "another sigap instance is already running (lock {} held)",
                lock_path.display()
            )
        })?;
        Ok(Self { _file: file })
    }
}

fn load_or_create_key(cfg: &Config, db_path: &Path) -> anyhow::Result<String> {
    let path = match cfg.store.key_path.as_deref().map(str::trim) {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => db_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
            .join("hmac.key"),
    };

    if path.exists() {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("cannot read key file {}", path.display()))?;
        let trimmed = raw.trim().to_string();
        if trimmed.len() != 64 || hex_decode_ok(&trimmed).is_none() {
            bail!("key file {} is not 64 hex characters", path.display());
        }
        return Ok(trimmed);
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let key = ApprovalManager::generate_key_hex();
    write_private_file(&path, key.as_bytes())?;
    tracing::warn!(
        path = %path.display(),
        "generated new approval key; back this file up"
    );
    Ok(key)
}

fn hex_decode_ok(raw: &str) -> Option<Vec<u8>> {
    if raw.len() % 2 != 0 {
        return None;
    }
    hex::decode(raw).ok()
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create key file {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot create key file {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn builtin_protected_nets() -> Vec<(IpNet, String)> {
    let mut nets = Vec::new();
    nets.push((
        "127.0.0.0/8".parse().expect("valid net"),
        "loopback ipv4".to_string(),
    ));
    nets.push((
        "::1/128".parse().expect("valid net"),
        "loopback ipv6".to_string(),
    ));

    for var in ["SSH_CLIENT", "SSH_CONNECTION"] {
        if let Ok(value) = std::env::var(var) {
            if let Some(first) = value.split_whitespace().next() {
                if let Ok(ip) = first.parse::<IpAddr>() {
                    if let Ok(net) = IpNet::new(ip, if ip.is_ipv4() { 32 } else { 128 }) {
                        nets.push((net, format!("{var} session")));
                    }
                }
            }
        }
    }

    if let Some(gateway) = default_gateway() {
        if let Ok(net) = IpNet::new(gateway, 32) {
            nets.push((net, "default gateway".to_string()));
        }
    }

    nets
}

fn default_gateway() -> Option<IpAddr> {
    let raw = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in raw.lines().skip(1) {
        let mut fields = line.split_whitespace();
        fields.next()?; // interface
        let destination = fields.next()?;
        let gateway = fields.next()?;
        if destination == "00000000" {
            let value = u32::from_str_radix(gateway, 16).ok()?;
            return Some(IpAddr::V4(Ipv4Addr::from(value.swap_bytes())));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigap_core::AuthConfig;

    fn test_config(dir: &Path) -> Config {
        let mut cfg = Config::default();
        cfg.store.path = dir.join("sigap.db").display().to_string();
        cfg.telegram.enabled = false;
        cfg.responder.dry_run = true;
        cfg.responder.mode = ResponseMode::Confirm;
        cfg.responder.never_ban = vec!["10.0.0.0/8".into()];
        cfg.auth.enabled = true;
        cfg.auth.max_failures = 3;
        cfg.auth.window_secs = 60;
        cfg.auth.escalation_secs = vec![60, 120];
        cfg.auth.source = sigap_core::AuthSourceKind::File;
        cfg.auth.log_paths = vec![dir.join("auth.log").display().to_string()];
        cfg
    }

    fn event(ip: &str, ts: DateTime<Utc>) -> AuthEvent {
        AuthEvent {
            ts,
            ip: ip.parse().unwrap(),
            user: Some("root".into()),
            outcome: sigap_detect::AuthOutcome::FailedPassword,
            raw: "Failed password for root".into(),
        }
    }

    #[tokio::test]
    async fn protected_ip_is_alerted_but_never_queued() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let mut app = App::build(cfg).await.unwrap();
        let now = Utc::now();
        for _ in 0..3 {
            let _ = app.ingest_auth_event(event("10.1.2.3", now)).await.unwrap();
        }
        assert!(app.store.pending_actions().unwrap().is_empty());
        let audit = app.store.recent_audit(10).unwrap();
        assert!(audit.iter().any(|a| a.outcome == "suppressed"));
    }

    #[tokio::test]
    async fn attacker_is_queued_and_dry_run_executes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let mut app = App::build(cfg).await.unwrap();
        let now = Utc::now();
        let mut finding = None;
        for i in 0..3 {
            finding = app
                .ingest_auth_event(event("203.0.113.9", now + chrono::Duration::seconds(i)))
                .await
                .unwrap();
        }
        assert!(finding.is_some());
        let pending = app.store.pending_actions().unwrap();
        assert_eq!(pending.len(), 1);
        let action = pending.into_iter().next().unwrap();

        let token = app
            .approvals
            .issue_for(action.id, action.expires_at.timestamp() as u32);
        let now_unix = Utc::now().timestamp().clamp(0, u32::MAX as i64) as u32;
        let parsed = app.approvals.verify(&token, now_unix).unwrap();
        let mut approved = app
            .store
            .consume_approval(&parsed.short_id, &parsed.nonce_hex(), Utc::now())
            .unwrap();
        assert_eq!(approved.id, action.id);
        app.actions.execute(&mut approved).await.unwrap();
        assert_eq!(approved.state, sigap_core::ActionState::Simulated);
        assert_eq!(app.store.bans().unwrap().len(), 1);
        assert!(
            app.store
                .auth_events_since(now - chrono::Duration::hours(1), 10)
                .unwrap()
                .len()
                >= 3
        );

        // Replay must fail.
        assert!(app
            .store
            .consume_approval(&parsed.short_id, &parsed.nonce_hex(), Utc::now())
            .is_err());
    }

    #[tokio::test]
    async fn duplicate_findings_are_deduplicated() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let mut app = App::build(cfg).await.unwrap();
        let now = Utc::now();
        for i in 0..3 {
            app.ingest_auth_event(event("203.0.113.9", now + chrono::Duration::seconds(i)))
                .await
                .unwrap();
        }
        // One more burst within the dedup window must not create a second action.
        for i in 0..3 {
            app.ingest_auth_event(event(
                "203.0.113.9",
                now + chrono::Duration::seconds(10 + i),
            ))
            .await
            .unwrap();
        }
        assert_eq!(app.store.pending_actions().unwrap().len(), 1);
        assert_eq!(app.store.recent_findings(10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn state_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        {
            let app = App::build(cfg.clone()).await.unwrap();
            let mut action = ActionRequest::new(
                ActionKind::BanIp {
                    ip: "198.51.100.50".parse().unwrap(),
                    duration_secs: Some(3600),
                    reason: "persist".into(),
                },
                None,
                "test",
                chrono::Duration::seconds(60),
                false,
                true,
                Utc::now(),
            );
            app.actions.execute(&mut action).await.unwrap();
            app.store.setting_set("mode", "auto").unwrap();
            assert_eq!(app.store.bans().unwrap().len(), 1);
        }

        let app = App::build(cfg).await.unwrap();
        assert_eq!(app.store.bans().unwrap().len(), 1);
        assert_eq!(app.flags.mode(), ResponseMode::Auto);
    }

    #[tokio::test]
    async fn plans_actions_for_process_and_fim() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("watch");
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("app.conf");
        std::fs::write(&file, b"x").unwrap();
        let mut cfg = test_config(dir.path());
        cfg.fim.enabled = true;
        cfg.fim.roots = vec![root.display().to_string()];
        let app = App::build(cfg).await.unwrap();

        let process_finding = Finding::new(
            "process",
            Severity::High,
            90,
            "t",
            "d",
            Subject::Process(999_999),
            serde_json::json!({}),
            "proc-test",
            Utc::now(),
        )
        .with_action(ActionKind::FreezeProcess {
            pid: 999_999,
            start_time: Some(1),
        });
        let actions = app.plan_actions(&process_finding).unwrap();
        assert_eq!(actions.len(), 1);
        assert!(matches!(actions[0].kind, ActionKind::FreezeProcess { .. }));
        assert!(actions[0].requires_approval);

        let path = file.display().to_string();
        let fim_finding = Finding::new(
            "fim",
            Severity::High,
            90,
            "t",
            "d",
            Subject::Path(path.clone()),
            serde_json::json!({
                "old_sha256": "a".repeat(64),
                "new_sha256": "b".repeat(64),
            }),
            "fim-test",
            Utc::now(),
        )
        .with_action(ActionKind::RestoreFile {
            path: path.clone(),
            sha256: Some("a".repeat(64)),
        });
        let actions = app.plan_actions(&fim_finding).unwrap();
        assert!(actions
            .iter()
            .any(|action| matches!(action.kind, ActionKind::RestoreFile { .. })));
        assert!(actions
            .iter()
            .any(|action| matches!(action.kind, ActionKind::AcceptBaseline { .. })));
        assert!(actions
            .iter()
            .any(|action| matches!(action.kind, ActionKind::QuarantineFile { .. })));
        assert!(actions.iter().all(|action| action.requires_approval));
    }

    #[test]
    fn gateway_hex_is_little_endian() {
        // 0101A8C0 -> 192.168.1.1
        let value = u32::from_str_radix("0101A8C0", 16).unwrap();
        assert_eq!(
            Ipv4Addr::from(value.swap_bytes()).to_string(),
            "192.168.1.1"
        );
    }

    #[test]
    fn auth_defaults_are_documented() {
        let auth = AuthConfig::default();
        assert_eq!(auth.max_failures, 5);
        assert_eq!(auth.window_secs, 60);
    }
}
