use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default)]
pub struct Config {
    pub telegram: TelegramConfig,
    pub responder: ResponderConfig,
    pub auth: AuthConfig,
    pub store: StoreConfig,
    pub logging: LoggingConfig,
    pub fim: FimConfig,
    pub process: ProcessConfig,
    pub network: NetworkConfig,
    pub hardening: HardeningConfig,
    pub audit: AuditConfig,
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.display().to_string(),
            source,
        })?;
        let cfg: Config = toml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(30..=3600).contains(&self.responder.approval_ttl_secs) {
            return Err(ConfigError::Invalid(
                "responder.approval_ttl_secs must be between 30 and 3600".into(),
            ));
        }
        if self.responder.mode == ResponseMode::Confirm && self.responder.approval_ttl_secs == 0 {
            return Err(ConfigError::Invalid(
                "confirm mode requires a non-zero approval TTL".into(),
            ));
        }
        if self.auth.enabled {
            if self.auth.window_secs == 0 {
                return Err(ConfigError::Invalid(
                    "auth.window_secs must be greater than zero".into(),
                ));
            }
            if self.auth.max_failures == 0 {
                return Err(ConfigError::Invalid(
                    "auth.max_failures must be greater than zero".into(),
                ));
            }
            if self.auth.escalation_secs.is_empty() {
                return Err(ConfigError::Invalid(
                    "auth.escalation_secs must contain at least one duration".into(),
                ));
            }
        }
        if self.auth.event_retention_days == 0 || self.auth.event_retention_days > 365 {
            return Err(ConfigError::Invalid(
                "auth.event_retention_days must be between 1 and 365".into(),
            ));
        }
        if !(1..=1024).contains(&self.fim.max_file_size_mb) {
            return Err(ConfigError::Invalid(
                "fim.max_file_size_mb must be between 1 and 1024".into(),
            ));
        }
        if !(100..=60_000).contains(&self.fim.debounce_ms) {
            return Err(ConfigError::Invalid(
                "fim.debounce_ms must be between 100 and 60000".into(),
            ));
        }
        if self.fim.burst_files < 10 {
            return Err(ConfigError::Invalid(
                "fim.burst_files must be at least 10".into(),
            ));
        }
        if self.fim.burst_window_secs == 0 {
            return Err(ConfigError::Invalid(
                "fim.burst_window_secs must be greater than zero".into(),
            ));
        }
        if !(1..=1024).contains(&self.fim.vault_max_file_mb) {
            return Err(ConfigError::Invalid(
                "fim.vault_max_file_mb must be between 1 and 1024".into(),
            ));
        }
        if self.process.enabled {
            if !(2..=300).contains(&self.process.interval_secs) {
                return Err(ConfigError::Invalid(
                    "process.interval_secs must be between 2 and 300".into(),
                ));
            }
            if !(10..=100).contains(&self.process.cpu_threshold) {
                return Err(ConfigError::Invalid(
                    "process.cpu_threshold must be between 10 and 100".into(),
                ));
            }
            if self.process.cpu_samples == 0 {
                return Err(ConfigError::Invalid(
                    "process.cpu_samples must be greater than zero".into(),
                ));
            }
            if !(60..=86_400).contains(&self.process.auto_resume_secs) {
                return Err(ConfigError::Invalid(
                    "process.auto_resume_secs must be between 60 and 86400".into(),
                ));
            }
        }
        if self.audit.anchor_interval_hours == 0 {
            return Err(ConfigError::Invalid(
                "audit.anchor_interval_hours must be greater than zero".into(),
            ));
        }
        if self.telegram.enabled {
            if self.telegram.allowed_user_ids.is_empty() {
                return Err(ConfigError::Invalid(
                    "telegram.allowed_user_ids must not be empty when Telegram is enabled \
                     (fail-closed)"
                        .into(),
                ));
            }
            if self.telegram.allowed_chat_ids.is_empty() {
                return Err(ConfigError::Invalid(
                    "telegram.allowed_chat_ids must not be empty when Telegram is enabled \
                     (fail-closed)"
                        .into(),
                ));
            }
        }
        if self.store.path.trim().is_empty() {
            return Err(ConfigError::Invalid("store.path must not be empty".into()));
        }
        // Parse eagerly so a bad guard entry cannot silently disable protection.
        self.never_ban_nets()?;
        Ok(())
    }

    /// Configured never-ban networks, tagged with the reason they are protected.
    pub fn never_ban_nets(&self) -> Result<Vec<(IpNet, String)>, ConfigError> {
        let mut out = Vec::new();
        for raw in &self.responder.never_ban {
            let net = parse_net(raw).map_err(|e| {
                ConfigError::Invalid(format!("responder.never_ban entry {raw:?}: {e}"))
            })?;
            out.push((net, format!("never_ban:{raw}")));
        }
        Ok(out)
    }
}

pub fn parse_net(raw: &str) -> Result<IpNet, String> {
    let trimmed = raw.trim();
    if let Ok(net) = IpNet::from_str(trimmed) {
        return Ok(net);
    }
    match IpAddr::from_str(trimmed) {
        Ok(IpAddr::V4(v4)) => Ok(IpNet::new(IpAddr::V4(v4), 32).expect("valid v4 prefix")),
        Ok(IpAddr::V6(v6)) => Ok(IpNet::new(IpAddr::V6(v6), 128).expect("valid v6 prefix")),
        Err(e) => Err(e.to_string()),
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct TelegramConfig {
    pub enabled: bool,
    pub token_env: String,
    pub allowed_user_ids: Vec<u64>,
    pub allowed_chat_ids: Vec<i64>,
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            token_env: "SIGAP_TG_TOKEN".into(),
            allowed_user_ids: Vec::new(),
            allowed_chat_ids: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ResponderConfig {
    pub mode: ResponseMode,
    pub dry_run: bool,
    pub approval_ttl_secs: u64,
    pub dedup_window_secs: u64,
    pub max_findings_per_minute: u32,
    pub never_ban: Vec<String>,
    pub protected_processes: Vec<String>,
}

impl Default for ResponderConfig {
    fn default() -> Self {
        Self {
            mode: ResponseMode::Confirm,
            dry_run: true,
            approval_ttl_secs: 600,
            dedup_window_secs: 600,
            max_findings_per_minute: 60,
            never_ban: Vec::new(),
            protected_processes: ["systemd", "init", "sshd", "sigapd", "cron", "dbus-daemon"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    AlertOnly,
    #[default]
    Confirm,
    Tiered,
    Auto,
}

impl ResponseMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlertOnly => "alert_only",
            Self::Confirm => "confirm",
            Self::Tiered => "tiered",
            Self::Auto => "auto",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "alert_only" | "alert-only" | "alert" => Some(Self::AlertOnly),
            "confirm" => Some(Self::Confirm),
            "tiered" => Some(Self::Tiered),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct AuthConfig {
    pub enabled: bool,
    pub source: AuthSourceKind,
    pub log_paths: Vec<String>,
    pub journald_units: Vec<String>,
    pub window_secs: u64,
    pub max_failures: u32,
    pub escalation_secs: Vec<u64>,
    pub from_start: bool,
    /// Raw auth events are retained to power the replay lab.
    pub event_retention_days: u64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            source: AuthSourceKind::Auto,
            log_paths: vec!["/var/log/auth.log".into(), "/var/log/secure".into()],
            journald_units: vec!["sshd".into()],
            window_secs: 60,
            max_failures: 5,
            escalation_secs: vec![3600, 21600, 86400],
            from_start: false,
            event_retention_days: 30,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthSourceKind {
    #[default]
    Auto,
    File,
    Journald,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct StoreConfig {
    pub path: String,
    pub key_path: Option<String>,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            path: "./data/sigap.db".into(),
            key_path: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
    pub json: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            json: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct FimConfig {
    pub enabled: bool,
    pub roots: Vec<String>,
    pub exclude: Vec<String>,
    pub max_file_size_mb: u64,
    pub debounce_ms: u64,
    pub burst_files: u32,
    pub burst_window_secs: u64,
    /// Capture the initial baseline automatically when the store is empty.
    pub auto_baseline: bool,
    /// Directories where canary files are expected (created on demand).
    pub canary_dirs: Vec<String>,
    /// Files whose contents are kept for one-tap rollback (globs allowed).
    pub vault_paths: Vec<String>,
    pub vault_keep_versions: u32,
    pub vault_max_file_mb: u64,
    /// Optional decoy TCP listeners; any connection is treated as suspicious.
    pub trap_ports: Vec<u16>,
}

impl Default for FimConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            roots: Vec::new(),
            exclude: Vec::new(),
            max_file_size_mb: 32,
            debounce_ms: 800,
            burst_files: 200,
            burst_window_secs: 60,
            auto_baseline: false,
            canary_dirs: Vec::new(),
            vault_paths: vec![
                "/etc/ssh/sshd_config".into(),
                "/etc/sudoers".into(),
                "/root/.ssh/authorized_keys".into(),
            ],
            vault_keep_versions: 5,
            vault_max_file_mb: 2,
            trap_ports: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ProcessConfig {
    pub enabled: bool,
    pub interval_secs: u64,
    pub cpu_threshold: u8,
    pub cpu_samples: u32,
    /// Freeze automatically on Critical process findings (still reversible).
    pub auto_freeze: bool,
    /// Auto-resume a frozen process if the operator does not decide.
    pub auto_resume_secs: u64,
    pub allow_paths: Vec<String>,
    pub allow_comms: Vec<String>,
}

impl Default for ProcessConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: 10,
            cpu_threshold: 85,
            cpu_samples: 3,
            auto_freeze: false,
            auto_resume_secs: 600,
            allow_paths: Vec::new(),
            allow_comms: vec!["systemd".into(), "sshd".into(), "sigapd".into()],
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct AuditConfig {
    /// Post the audit chain head to Telegram at this interval.
    pub anchor_interval_hours: u64,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            anchor_interval_hours: 24,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default)]
pub struct NetworkConfig {
    pub enabled: bool,
    pub feeds: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct HardeningConfig {
    pub enabled: bool,
    pub schedule_cron: String,
}

impl Default for HardeningConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            schedule_cron: "0 6 * * *".into(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_ip_is_accepted_as_host_route() {
        let net = parse_net("203.0.113.9").unwrap();
        assert_eq!(net.to_string(), "203.0.113.9/32");
        let net6 = parse_net("2001:db8::1").unwrap();
        assert_eq!(net6.to_string(), "2001:db8::1/128");
    }

    #[test]
    fn telegram_enabled_without_allowlist_is_rejected() {
        let mut cfg = Config::default();
        cfg.telegram.enabled = true;
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("allowed_user_ids"));
    }

    #[test]
    fn invalid_never_ban_entry_is_rejected() {
        let mut cfg = Config::default();
        cfg.responder.never_ban = vec!["not-an-ip".into()];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn defaults_are_safe() {
        let cfg = Config::default();
        assert!(cfg.responder.dry_run);
        assert_eq!(cfg.responder.mode, ResponseMode::Confirm);
        assert!(!cfg.telegram.enabled);
        cfg.validate().unwrap();
    }

    #[test]
    fn parses_sample_config() {
        let raw = r#"
[telegram]
enabled = true
allowed_user_ids = [111]
allowed_chat_ids = [111]

[responder]
mode = "confirm"
dry_run = true
never_ban = ["198.51.100.7"]

[auth]
max_failures = 6
window_secs = 90
"#;
        let cfg: Config = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.auth.max_failures, 6);
        assert_eq!(cfg.responder.never_ban.len(), 1);
    }
}
