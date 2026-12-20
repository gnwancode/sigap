use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use sigap_core::{ActionKind, ActionRequest, ActionState, NeverBan, ResponseMode};
use sigap_store::{AuditEntry, BanRecord, Store, StoreError, Vault, WhitelistEntry};

use crate::firewall::Firewall;

const MAX_BAN_SECS: u64 = 30 * 24 * 3600;

#[derive(Debug)]
pub struct RuntimeFlags {
    dry_run: AtomicBool,
    paused: AtomicBool,
    mode: AtomicU8,
}

impl Default for RuntimeFlags {
    fn default() -> Self {
        Self::new(true, ResponseMode::Confirm)
    }
}

impl RuntimeFlags {
    pub fn new(dry_run: bool, mode: ResponseMode) -> Self {
        Self {
            dry_run: AtomicBool::new(dry_run),
            paused: AtomicBool::new(false),
            mode: AtomicU8::new(mode_code(mode)),
        }
    }

    pub fn mode(&self) -> ResponseMode {
        match self.mode.load(Ordering::SeqCst) {
            0 => ResponseMode::AlertOnly,
            1 => ResponseMode::Confirm,
            2 => ResponseMode::Tiered,
            _ => ResponseMode::Auto,
        }
    }

    pub fn set_mode(&self, mode: ResponseMode) {
        self.mode.store(mode_code(mode), Ordering::SeqCst);
    }

    pub fn dry_run(&self) -> bool {
        self.dry_run.load(Ordering::SeqCst)
    }

    pub fn set_dry_run(&self, value: bool) {
        self.dry_run.store(value, Ordering::SeqCst);
    }

    pub fn paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn set_paused(&self, value: bool) {
        self.paused.store(value, Ordering::SeqCst);
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GuardError {
    #[error("alamat {ip} dilindungi: {reason}")]
    Protected { ip: IpAddr, reason: String },
    #[error("alamat {ip} ada di whitelist ({net})")]
    Whitelisted { ip: IpAddr, net: String },
    #[error("proses {pid} dilindungi dan tidak boleh dihentikan")]
    ProtectedProcess { pid: u32 },
    #[error("CIDR terlalu luas: /{prefix} (minimum /{min})")]
    WhitelistTooBroad { prefix: u8, min: u8 },
    #[error("path tidak diizinkan: {path} ({reason})")]
    PathNotAllowed { path: String, reason: String },
    #[error("batas durasi blokir adalah 30 hari")]
    DurationTooLong,
    #[error("aksi dijeda oleh operator")]
    Paused,
}

pub struct ActionService {
    store: Arc<Store>,
    firewall: Arc<dyn Firewall>,
    never_ban: Arc<NeverBan>,
    flags: Arc<RuntimeFlags>,
    protected_processes: Vec<String>,
    self_pid: u32,
    vault: Option<Arc<Vault>>,
    file_roots: Vec<PathBuf>,
    auto_resume_secs: u64,
}

impl ActionService {
    pub fn new(
        store: Arc<Store>,
        firewall: Arc<dyn Firewall>,
        never_ban: Arc<NeverBan>,
        flags: Arc<RuntimeFlags>,
        protected_processes: Vec<String>,
    ) -> Self {
        Self {
            store,
            firewall,
            never_ban,
            flags,
            protected_processes,
            self_pid: std::process::id(),
            vault: None,
            file_roots: Vec::new(),
            auto_resume_secs: 600,
        }
    }

    /// Enable file actions and forensic snapshots.
    pub fn with_file_ops(
        mut self,
        vault: Arc<Vault>,
        file_roots: Vec<PathBuf>,
        auto_resume_secs: u64,
    ) -> Self {
        self.vault = Some(vault);
        self.file_roots = file_roots;
        self.auto_resume_secs = auto_resume_secs.max(60);
        self
    }

    pub fn vault(&self) -> Option<&Arc<Vault>> {
        self.vault.as_ref()
    }

    pub fn auto_resume_secs(&self) -> u64 {
        self.auto_resume_secs
    }

    pub fn firewall(&self) -> &Arc<dyn Firewall> {
        &self.firewall
    }

    pub fn flags(&self) -> &Arc<RuntimeFlags> {
        &self.flags
    }

    /// Reject actions that would cut off the operator or the system itself.
    pub fn guard(&self, kind: &ActionKind) -> Result<(), GuardError> {
        match kind {
            ActionKind::BanIp {
                ip, duration_secs, ..
            } => {
                if let Some(secs) = duration_secs {
                    if *secs > MAX_BAN_SECS {
                        return Err(GuardError::DurationTooLong);
                    }
                }
                self.guard_ip(*ip)
            }
            ActionKind::KillProcess { pid, .. } | ActionKind::FreezeProcess { pid, .. } => {
                self.guard_pid(*pid)
            }
            ActionKind::ResumeProcess { .. } => Ok(()),
            ActionKind::QuarantineFile { path, .. }
            | ActionKind::RestoreFile { path, .. }
            | ActionKind::AcceptBaseline { path } => self.guard_path(path),
            ActionKind::WhitelistIp { net, .. } => {
                let min_prefix = if net.addr().is_ipv4() { 8 } else { 16 };
                if net.prefix_len() < min_prefix {
                    return Err(GuardError::WhitelistTooBroad {
                        prefix: net.prefix_len(),
                        min: min_prefix,
                    });
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn guard_path(&self, path: &str) -> Result<(), GuardError> {
        let path = std::path::Path::new(path);
        crate::fileops::ensure_under_roots(path, &self.file_roots)
            .map(|_| ())
            .map_err(|err| GuardError::PathNotAllowed {
                path: path.display().to_string(),
                reason: err.to_string(),
            })
    }

    pub fn guard_ip(&self, ip: IpAddr) -> Result<(), GuardError> {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return Err(GuardError::Protected {
                ip,
                reason: "alamat loopback/unspecified/multicast".into(),
            });
        }
        if let IpAddr::V4(v4) = ip {
            if v4.is_broadcast() {
                return Err(GuardError::Protected {
                    ip,
                    reason: "alamat broadcast".into(),
                });
            }
        }
        if let Some(reason) = self.never_ban.check(ip) {
            return Err(GuardError::Protected {
                ip,
                reason: reason.to_string(),
            });
        }
        if let Some(net) = self
            .store
            .is_whitelisted(ip)
            .map_err(|_| GuardError::Protected {
                ip,
                reason: "gagal membaca whitelist".into(),
            })?
        {
            return Err(GuardError::Whitelisted { ip, net });
        }
        Ok(())
    }

    fn guard_pid(&self, pid: u32) -> Result<(), GuardError> {
        if pid <= 1 || pid == self.self_pid || pid == std::process::id() {
            return Err(GuardError::ProtectedProcess { pid });
        }
        let comm = process_comm(pid).unwrap_or_default();
        if self
            .protected_processes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&comm))
        {
            return Err(GuardError::ProtectedProcess { pid });
        }
        Ok(())
    }

    /// Execute an action. Caller is responsible for having marked approval.
    pub async fn execute(&self, action: &mut ActionRequest) -> anyhow::Result<()> {
        if let Err(err) = self.guard(&action.kind) {
            self.fail(action, err.to_string())?;
            return Err(err.into());
        }
        if self.flags.paused() && action.kind.is_destructive() {
            self.fail(action, "dijeda oleh operator".into())?;
            anyhow::bail!("aksi dijeda oleh operator");
        }

        let dry_run = self.flags.dry_run();
        match action.kind.clone() {
            ActionKind::BanIp {
                ip,
                duration_secs,
                reason,
            } => {
                let duration = duration_secs.map(Duration::from_secs);
                if dry_run {
                    self.record_ban(action, ip, duration, &reason, true)?;
                    self.finish(
                        action,
                        ActionState::Simulated,
                        Some(format!("dry-run: would ban {ip}")),
                    )?;
                } else {
                    if let Err(err) = self.firewall.ensure_ready().await {
                        self.fail(action, format!("firewall tidak siap: {err}"))?;
                        return Err(anyhow::anyhow!("firewall tidak siap: {err}"));
                    }
                    if let Err(err) = self.firewall.ban(ip, duration).await {
                        self.fail(action, format!("firewall ban gagal: {err}"))?;
                        return Err(anyhow::anyhow!("firewall ban gagal: {err}"));
                    }
                    self.record_ban(action, ip, duration, &reason, false)?;
                    self.finish(
                        action,
                        ActionState::Executed,
                        Some(format!("{ip} diblokir via {}", self.firewall.backend())),
                    )?;
                }
            }
            ActionKind::UnbanIp { ip } => {
                let existing = self.store.get_ban(ip)?;
                let real_ban = existing.as_ref().is_some_and(|ban| !ban.simulated);
                if dry_run && !real_ban {
                    self.store.ban_remove(ip)?;
                    self.finish(
                        action,
                        ActionState::Simulated,
                        Some(format!("dry-run: would unban {ip}")),
                    )?;
                } else {
                    if let Err(err) = self.firewall.unban(ip).await {
                        self.fail(action, format!("firewall unban gagal: {err}"))?;
                        return Err(anyhow::anyhow!("firewall unban gagal: {err}"));
                    }
                    self.store.ban_remove(ip)?;
                    self.finish(
                        action,
                        ActionState::Executed,
                        Some(format!("blokir {ip} dibuka")),
                    )?;
                }
            }
            ActionKind::WhitelistIp { net, note } => {
                self.store.whitelist_add(&WhitelistEntry {
                    net,
                    note: note.clone(),
                    added_at: Utc::now(),
                    added_by: action.actor.clone(),
                })?;
                let single_host = (net.addr().is_ipv4() && net.prefix_len() == 32)
                    || (net.addr().is_ipv6() && net.prefix_len() == 128);
                if single_host {
                    let ip = net.addr();
                    if let Ok(Some(existing)) = self.store.get_ban(ip) {
                        if !existing.simulated {
                            // Restoring access is fail-safe, so lift a real ban
                            // even while dry-run is enabled.
                            if let Err(err) = self.firewall.unban(ip).await {
                                tracing::warn!(%ip, error = %err, "gagal membuka blokir saat whitelist");
                            }
                        }
                    }
                    let _ = self.store.ban_remove(ip);
                }
                self.finish(
                    action,
                    ActionState::Executed,
                    Some(format!("{net} di-whitelist")),
                )?;
            }
            ActionKind::FreezeProcess { pid, start_time } => {
                if dry_run {
                    self.finish(
                        action,
                        ActionState::Simulated,
                        Some(format!("dry-run: would freeze proses {pid}")),
                    )?;
                } else {
                    if let Some(vault) = &self.vault {
                        if let Err(err) =
                            crate::process::snapshot(pid, start_time, &self.store, vault)
                        {
                            tracing::warn!(pid, error = %err, "snapshot before freeze failed");
                        }
                    }
                    match crate::process::freeze(pid, start_time) {
                        Ok(start) => {
                            crate::process::record_frozen(
                                &self.store,
                                pid,
                                start,
                                &action.id.to_string(),
                                self.auto_resume_secs,
                            )?;
                            self.finish(
                                action,
                                ActionState::Executed,
                                Some(format!(
                                    "proses {pid} dibekukan; auto-resume {} detik",
                                    self.auto_resume_secs
                                )),
                            )?;
                        }
                        Err(err) => {
                            self.fail(action, format!("freeze gagal: {err}"))?;
                            return Err(err);
                        }
                    }
                }
            }
            ActionKind::ResumeProcess { pid, start_time } => {
                if dry_run {
                    self.finish(
                        action,
                        ActionState::Simulated,
                        Some(format!("dry-run: would resume proses {pid}")),
                    )?;
                } else {
                    match crate::process::resume(pid, start_time) {
                        Ok(()) => {
                            let _ = self.store.frozen_remove(pid);
                            self.finish(
                                action,
                                ActionState::Executed,
                                Some(format!("proses {pid} dilanjutkan")),
                            )?;
                        }
                        Err(err) => {
                            self.fail(action, format!("resume gagal: {err}"))?;
                            return Err(err);
                        }
                    }
                }
            }
            ActionKind::KillProcess { pid, start_time } => {
                if dry_run {
                    self.finish(
                        action,
                        ActionState::Simulated,
                        Some(format!("dry-run: would kill proses {pid}")),
                    )?;
                } else {
                    if let Some(vault) = &self.vault {
                        if let Err(err) =
                            crate::process::snapshot(pid, start_time, &self.store, vault)
                        {
                            tracing::warn!(pid, error = %err, "snapshot before kill failed");
                        }
                    }
                    match crate::process::kill(pid, start_time) {
                        Ok(()) => {
                            let _ = self.store.frozen_remove(pid);
                            self.finish(
                                action,
                                ActionState::Executed,
                                Some(format!("proses {pid} dihentikan")),
                            )?;
                        }
                        Err(err) => {
                            self.fail(action, format!("kill gagal: {err}"))?;
                            return Err(err);
                        }
                    }
                }
            }
            ActionKind::QuarantineFile { path, sha256 } => {
                if dry_run {
                    self.finish(
                        action,
                        ActionState::Simulated,
                        Some(format!("dry-run: would quarantine {path}")),
                    )?;
                } else {
                    let Some(vault) = &self.vault else {
                        self.fail(action, "vault tidak dikonfigurasi".into())?;
                        anyhow::bail!("vault tidak dikonfigurasi");
                    };
                    let canonical = match crate::fileops::ensure_under_roots(
                        std::path::Path::new(&path),
                        &self.file_roots,
                    ) {
                        Ok(path) => path,
                        Err(err) => {
                            self.fail(action, err.to_string())?;
                            return Err(err);
                        }
                    };
                    match crate::fileops::quarantine(vault, &canonical, sha256.as_deref()) {
                        Ok(sha) => {
                            self.finish(
                                action,
                                ActionState::Executed,
                                Some(format!("{path} dikarantina (blob {sha})")),
                            )?;
                        }
                        Err(err) => {
                            self.fail(action, format!("quarantine gagal: {err}"))?;
                            return Err(err);
                        }
                    }
                }
            }
            ActionKind::RestoreFile { path, sha256 } => {
                if dry_run {
                    self.finish(
                        action,
                        ActionState::Simulated,
                        Some(format!("dry-run: would restore {path}")),
                    )?;
                } else {
                    let Some(vault) = &self.vault else {
                        self.fail(action, "vault tidak dikonfigurasi".into())?;
                        anyhow::bail!("vault tidak dikonfigurasi");
                    };
                    let canonical = match crate::fileops::ensure_under_roots(
                        std::path::Path::new(&path),
                        &self.file_roots,
                    ) {
                        Ok(path) => path,
                        Err(err) => {
                            self.fail(action, err.to_string())?;
                            return Err(err);
                        }
                    };
                    match crate::fileops::restore(vault, &canonical, sha256.as_deref()) {
                        Ok((sha, size)) => {
                            self.finish(
                                action,
                                ActionState::Executed,
                                Some(format!("{path} dipulihkan dari {sha} ({size} byte)")),
                            )?;
                        }
                        Err(err) => {
                            self.fail(action, format!("restore gagal: {err}"))?;
                            return Err(err);
                        }
                    }
                }
            }
            ActionKind::AcceptBaseline { path } => {
                if dry_run {
                    self.finish(
                        action,
                        ActionState::Simulated,
                        Some(format!("dry-run: would accept baseline {path}")),
                    )?;
                } else {
                    let canonical = match crate::fileops::ensure_under_roots(
                        std::path::Path::new(&path),
                        &self.file_roots,
                    ) {
                        Ok(path) => path,
                        Err(err) => {
                            self.fail(action, err.to_string())?;
                            return Err(err);
                        }
                    };
                    match crate::fileops::accept_baseline(&self.store, &canonical) {
                        Ok(record) => {
                            self.finish(
                                action,
                                ActionState::Executed,
                                Some(format!("baseline diterima ({})", record.sha256)),
                            )?;
                        }
                        Err(err) => {
                            self.fail(action, format!("accept baseline gagal: {err}"))?;
                            return Err(err);
                        }
                    }
                }
            }
            ActionKind::Pause => {
                self.flags.set_paused(true);
                self.finish(action, ActionState::Executed, Some("aksi dijeda".into()))?;
            }
            ActionKind::Resume => {
                self.flags.set_paused(false);
                self.finish(
                    action,
                    ActionState::Executed,
                    Some("aksi dilanjutkan".into()),
                )?;
            }
            ActionKind::Audit => {
                self.finish(action, ActionState::Executed, Some("audit diminta".into()))?;
            }
        }
        self.audit(action)?;
        Ok(())
    }

    fn record_ban(
        &self,
        action: &ActionRequest,
        ip: IpAddr,
        duration: Option<Duration>,
        reason: &str,
        simulated: bool,
    ) -> Result<(), StoreError> {
        let created_at = Utc::now();
        let expires_at =
            duration.map(|d| created_at + chrono::Duration::from_std(d).unwrap_or_default());
        self.store.ban_upsert(&BanRecord {
            ip,
            backend: self.firewall.backend(),
            reason: reason.to_string(),
            created_at,
            expires_at,
            simulated,
            action_id: action.id.to_string(),
        })?;
        if !simulated {
            self.store.bump_ban_count(ip)?;
        }
        Ok(())
    }

    fn finish(
        &self,
        action: &mut ActionRequest,
        state: ActionState,
        result: Option<String>,
    ) -> Result<(), StoreError> {
        self.store.set_action_state(action, state, result)
    }

    /// Record a failure and make sure it reaches the audit trail.
    fn fail(&self, action: &mut ActionRequest, detail: String) -> Result<(), StoreError> {
        self.finish(action, ActionState::Failed, Some(detail))?;
        self.audit(action)
    }

    fn audit(&self, action: &ActionRequest) -> Result<(), StoreError> {
        self.store.append_audit(&AuditEntry {
            ts: Utc::now(),
            actor: action.actor.clone(),
            action: action.kind.type_name().to_string(),
            target: action
                .kind
                .target_ip()
                .map(|ip| ip.to_string())
                .or_else(|| action.kind.target_pid().map(|p| format!("pid:{p}")))
                .or_else(|| action.kind.target_path().map(str::to_string))
                .unwrap_or_else(|| "-".into()),
            outcome: action.state.as_str().to_string(),
            detail: action.result.clone().unwrap_or_default(),
            prev_hash: String::new(),
            hash: String::new(),
        })?;
        Ok(())
    }

    /// Remove bans whose deadline has passed. Returns the affected addresses.
    pub async fn reap_expired_bans(&self) -> anyhow::Result<Vec<IpAddr>> {
        let now = Utc::now();
        let mut reaped = Vec::new();
        for ban in self.store.bans()? {
            if !ban.is_expired(now) {
                continue;
            }
            if !ban.simulated {
                if let Err(err) = self.firewall.unban(ban.ip).await {
                    tracing::warn!(ip = %ban.ip, error = %err, "failed to lift expired ban");
                    continue;
                }
            }
            self.store.ban_remove(ban.ip)?;
            reaped.push(ban.ip);
            tracing::info!(ip = %ban.ip, "expired ban lifted");
        }
        Ok(reaped)
    }

    /// Auto-resume processes whose freeze deadline elapsed.
    pub async fn reap_expired_frozen(&self) -> anyhow::Result<Vec<u32>> {
        let resumed = crate::process::resume_expired(&self.store)?;
        for pid in &resumed {
            self.store.append_audit(&AuditEntry {
                ts: Utc::now(),
                actor: "sigap".into(),
                action: "resume_process".into(),
                target: format!("pid:{pid}"),
                outcome: "executed".into(),
                detail: "auto-resume setelah batas waktu".into(),
                prev_hash: String::new(),
                hash: String::new(),
            })?;
        }
        Ok(resumed)
    }

    pub fn is_dry_run(&self) -> bool {
        self.flags.dry_run()
    }
}

#[cfg(unix)]
fn process_comm(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
}

#[cfg(not(unix))]
fn process_comm(_pid: u32) -> Option<String> {
    None
}

/// Helper used by the daemon when computing escalation durations.
fn mode_code(mode: ResponseMode) -> u8 {
    match mode {
        ResponseMode::AlertOnly => 0,
        ResponseMode::Confirm => 1,
        ResponseMode::Tiered => 2,
        ResponseMode::Auto => 3,
    }
}

pub fn escalation_duration(escalation: &[u64], prior_bans: u64) -> Option<u64> {
    if escalation.is_empty() {
        return None;
    }
    let idx = (prior_bans as usize).min(escalation.len() - 1);
    Some(escalation[idx])
}

pub fn ipv4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

pub fn ipv6_loopback() -> IpAddr {
    IpAddr::V6(Ipv6Addr::LOCALHOST)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigap_core::ActionRequest;
    use sigap_store::Store;
    use std::sync::Mutex;

    struct RecordingFirewall {
        calls: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Firewall for RecordingFirewall {
        fn backend(&self) -> String {
            "recording".into()
        }
        async fn ensure_ready(&self) -> anyhow::Result<()> {
            Ok(())
        }
        async fn ban(&self, ip: IpAddr, _duration: Option<Duration>) -> anyhow::Result<()> {
            self.calls.lock().unwrap().push(format!("ban {ip}"));
            Ok(())
        }
        async fn unban(&self, ip: IpAddr) -> anyhow::Result<()> {
            self.calls.lock().unwrap().push(format!("unban {ip}"));
            Ok(())
        }
    }

    fn service(
        dry_run: bool,
    ) -> (
        tempfile::TempDir,
        Arc<Store>,
        ActionService,
        Arc<RecordingFirewall>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path().join("s.db")).unwrap());
        let mut never = NeverBan::default();
        never.add("10.0.0.0/8".parse().unwrap(), "admin lan");
        let flags = Arc::new(RuntimeFlags::new(dry_run, ResponseMode::Confirm));
        let fw = Arc::new(RecordingFirewall {
            calls: Mutex::new(Vec::new()),
        });
        let svc = ActionService::new(
            store.clone(),
            fw.clone(),
            Arc::new(never),
            flags,
            vec!["sshd".into(), "sigapd".into()],
        );
        (dir, store, svc, fw)
    }

    fn ban_action(ip: &str) -> ActionRequest {
        ActionRequest::new(
            ActionKind::BanIp {
                ip: ip.parse().unwrap(),
                duration_secs: Some(60),
                reason: "test".into(),
            },
            None,
            "tester",
            chrono::Duration::seconds(600),
            true,
            true,
            Utc::now(),
        )
    }

    #[test]
    fn guard_blocks_protected_and_whitelisted() {
        let (_dir, store, svc, _fw) = service(true);
        assert!(matches!(
            svc.guard(&ban_action("10.1.2.3").kind),
            Err(GuardError::Protected { .. })
        ));
        assert!(matches!(
            svc.guard(&ban_action("127.0.0.1").kind),
            Err(GuardError::Protected { .. })
        ));
        store
            .whitelist_add(&WhitelistEntry {
                net: "203.0.113.0/24".parse().unwrap(),
                note: "office".into(),
                added_at: Utc::now(),
                added_by: "test".into(),
            })
            .unwrap();
        assert!(matches!(
            svc.guard(&ban_action("203.0.113.9").kind),
            Err(GuardError::Whitelisted { .. })
        ));
        assert!(svc.guard(&ban_action("198.51.100.9").kind).is_ok());
    }

    #[tokio::test]
    async fn dry_run_records_without_touching_backend() {
        let (_dir, store, svc, fw) = service(true);
        let mut action = ban_action("198.51.100.9");
        svc.execute(&mut action).await.unwrap();
        assert_eq!(action.state, ActionState::Simulated);
        assert!(fw.calls.lock().unwrap().is_empty());
        assert_eq!(store.bans().unwrap().len(), 1);
        assert!(store.bans().unwrap()[0].simulated);
    }

    #[tokio::test]
    async fn real_run_calls_backend_and_audits() {
        let (_dir, store, svc, fw) = service(false);
        let mut action = ban_action("198.51.100.10");
        svc.execute(&mut action).await.unwrap();
        assert_eq!(action.state, ActionState::Executed);
        assert_eq!(fw.calls.lock().unwrap().as_slice(), ["ban 198.51.100.10"]);
        assert_eq!(store.recent_audit(10).unwrap().len(), 1);

        let mut unban = ActionRequest::new(
            ActionKind::UnbanIp {
                ip: "198.51.100.10".parse().unwrap(),
            },
            None,
            "tester",
            chrono::Duration::seconds(600),
            false,
            false,
            Utc::now(),
        );
        svc.execute(&mut unban).await.unwrap();
        assert!(fw
            .calls
            .lock()
            .unwrap()
            .contains(&"unban 198.51.100.10".to_string()));
        assert!(store.bans().unwrap().is_empty());
    }

    #[tokio::test]
    async fn paused_blocks_bans_but_resume_works() {
        let (_dir, _store, svc, _fw) = service(false);
        svc.flags().set_paused(true);
        let mut action = ban_action("198.51.100.11");
        assert!(svc.execute(&mut action).await.is_err());
        assert_eq!(action.state, ActionState::Failed);

        let mut resume = ActionRequest::new(
            ActionKind::Resume,
            None,
            "tester",
            chrono::Duration::seconds(600),
            false,
            false,
            Utc::now(),
        );
        svc.execute(&mut resume).await.unwrap();
        assert!(!svc.flags().paused());
        let mut retry = ban_action("198.51.100.11");
        svc.execute(&mut retry).await.unwrap();
    }

    #[test]
    fn escalation_is_capped_at_last_entry() {
        assert_eq!(escalation_duration(&[3600, 7200], 0), Some(3600));
        assert_eq!(escalation_duration(&[3600, 7200], 1), Some(7200));
        assert_eq!(escalation_duration(&[3600, 7200], 99), Some(7200));
        assert_eq!(escalation_duration(&[], 5), None);
    }

    #[tokio::test]
    async fn dry_run_still_lifts_a_real_ban() {
        let (_dir, store, svc, fw) = service(false);
        let mut ban = ban_action("198.51.100.60");
        svc.execute(&mut ban).await.unwrap();
        assert_eq!(fw.calls.lock().unwrap().len(), 1);

        // Switch to dry-run, then unban. Restoring access is fail-safe.
        svc.flags().set_dry_run(true);
        let mut unban = ActionRequest::new(
            ActionKind::UnbanIp {
                ip: "198.51.100.60".parse().unwrap(),
            },
            None,
            "tester",
            chrono::Duration::seconds(60),
            false,
            true,
            Utc::now(),
        );
        svc.execute(&mut unban).await.unwrap();
        assert_eq!(unban.state, ActionState::Executed);
        assert_eq!(
            fw.calls.lock().unwrap().as_slice(),
            ["ban 198.51.100.60", "unban 198.51.100.60"]
        );
        assert!(store.bans().unwrap().is_empty());
    }

    #[tokio::test]
    async fn firewall_failure_is_recorded_as_failed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path().join("s.db")).unwrap());
        let flags = Arc::new(RuntimeFlags::new(false, ResponseMode::Confirm));
        let svc = ActionService::new(
            store.clone(),
            Arc::new(FailingFirewall),
            Arc::new(NeverBan::default()),
            flags,
            vec![],
        );
        let mut action = ban_action("198.51.100.61");
        assert!(svc.execute(&mut action).await.is_err());
        assert_eq!(action.state, ActionState::Failed);
        let audit = store.recent_audit(10).unwrap();
        assert!(audit.iter().any(|entry| entry.outcome == "failed"));
    }

    struct FailingFirewall;

    #[async_trait::async_trait]
    impl Firewall for FailingFirewall {
        fn backend(&self) -> String {
            "failing".into()
        }
        async fn ensure_ready(&self) -> anyhow::Result<()> {
            Ok(())
        }
        async fn ban(&self, _ip: IpAddr, _duration: Option<Duration>) -> anyhow::Result<()> {
            anyhow::bail!("simulated firewall failure")
        }
        async fn unban(&self, _ip: IpAddr) -> anyhow::Result<()> {
            anyhow::bail!("simulated firewall failure")
        }
    }

    #[tokio::test]
    async fn freezes_and_resumes_real_process() {
        let (_dir, store, svc, _fw) = service(false);
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep binary");
        let pid = child.id();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let start = crate::process::read_start_time(pid).expect("start time");

        let mut freeze = ActionRequest::new(
            ActionKind::FreezeProcess {
                pid,
                start_time: Some(start),
            },
            None,
            "tester",
            chrono::Duration::seconds(60),
            false,
            false,
            Utc::now(),
        );
        svc.execute(&mut freeze).await.unwrap();
        assert_eq!(crate::process::read_state(pid), Some('T'));
        assert_eq!(store.frozen_list().unwrap().len(), 1);

        let mut resume = ActionRequest::new(
            ActionKind::ResumeProcess {
                pid,
                start_time: Some(start),
            },
            None,
            "tester",
            chrono::Duration::seconds(60),
            false,
            false,
            Utc::now(),
        );
        svc.execute(&mut resume).await.unwrap();
        assert_ne!(crate::process::read_state(pid), Some('T'));
        assert!(store.frozen_list().unwrap().is_empty());

        let _ = child.kill();
        let _ = child.wait();
    }

    #[tokio::test]
    async fn kills_real_process() {
        let (_dir, _store, svc, _fw) = service(false);
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep binary");
        let pid = child.id();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let start = crate::process::read_start_time(pid).expect("start time");
        let mut kill = ActionRequest::new(
            ActionKind::KillProcess {
                pid,
                start_time: Some(start),
            },
            None,
            "tester",
            chrono::Duration::seconds(60),
            false,
            false,
            Utc::now(),
        );
        svc.execute(&mut kill).await.unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success());
    }

    #[test]
    fn whitelist_cannot_disable_all_protection() {
        let (_dir, _store, svc, _fw) = service(true);
        let too_broad = ActionKind::WhitelistIp {
            net: "0.0.0.0/0".parse().unwrap(),
            note: "oops".into(),
        };
        assert!(matches!(
            svc.guard(&too_broad),
            Err(GuardError::WhitelistTooBroad { .. })
        ));
        let wide_v6 = ActionKind::WhitelistIp {
            net: "2001:db8::/8".parse().unwrap(),
            note: "oops".into(),
        };
        assert!(matches!(
            svc.guard(&wide_v6),
            Err(GuardError::WhitelistTooBroad { .. })
        ));
        let ok = ActionKind::WhitelistIp {
            net: "203.0.113.0/24".parse().unwrap(),
            note: "office".into(),
        };
        assert!(svc.guard(&ok).is_ok());
    }
}
