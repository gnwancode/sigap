use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Every action the agent can take. Arguments are strongly typed: there is no
/// free-form command field, so a compromised control channel cannot turn this
/// into arbitrary code execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum ActionKind {
    BanIp {
        ip: IpAddr,
        duration_secs: Option<u64>,
        reason: String,
    },
    UnbanIp {
        ip: IpAddr,
    },
    WhitelistIp {
        net: IpNet,
        note: String,
    },
    KillProcess {
        pid: u32,
        #[serde(default)]
        start_time: Option<u64>,
    },
    FreezeProcess {
        pid: u32,
        #[serde(default)]
        start_time: Option<u64>,
    },
    ResumeProcess {
        pid: u32,
        #[serde(default)]
        start_time: Option<u64>,
    },
    QuarantineFile {
        path: String,
        #[serde(default)]
        sha256: Option<String>,
    },
    RestoreFile {
        path: String,
        #[serde(default)]
        sha256: Option<String>,
    },
    AcceptBaseline {
        path: String,
    },
    Pause,
    Resume,
    Audit,
}

impl ActionKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::BanIp { .. } => "ban_ip",
            Self::UnbanIp { .. } => "unban_ip",
            Self::WhitelistIp { .. } => "whitelist_ip",
            Self::KillProcess { .. } => "kill_process",
            Self::FreezeProcess { .. } => "freeze_process",
            Self::ResumeProcess { .. } => "resume_process",
            Self::QuarantineFile { .. } => "quarantine_file",
            Self::RestoreFile { .. } => "restore_file",
            Self::AcceptBaseline { .. } => "accept_baseline",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Audit => "audit",
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::BanIp { ip, .. } => format!("Blokir {ip}"),
            Self::UnbanIp { ip } => format!("Buka blokir {ip}"),
            Self::WhitelistIp { net, .. } => format!("Whitelist {net}"),
            Self::KillProcess { pid, .. } => format!("Hentikan proses {pid}"),
            Self::FreezeProcess { pid, .. } => format!("Bekukan proses {pid}"),
            Self::ResumeProcess { pid, .. } => format!("Lanjutkan proses {pid}"),
            Self::QuarantineFile { path, .. } => format!("Karantina {}", short_path(path)),
            Self::RestoreFile { path, .. } => format!("Pulihkan {}", short_path(path)),
            Self::AcceptBaseline { path } => format!("Terima baseline {}", short_path(path)),
            Self::Pause => "Jeda semua aksi".into(),
            Self::Resume => "Lanjutkan aksi".into(),
            Self::Audit => "Jalankan audit".into(),
        }
    }

    pub fn target_ip(&self) -> Option<IpAddr> {
        match self {
            Self::BanIp { ip, .. } | Self::UnbanIp { ip } => Some(*ip),
            _ => None,
        }
    }

    pub fn target_pid(&self) -> Option<u32> {
        match self {
            Self::KillProcess { pid, .. }
            | Self::FreezeProcess { pid, .. }
            | Self::ResumeProcess { pid, .. } => Some(*pid),
            _ => None,
        }
    }

    pub fn target_path(&self) -> Option<&str> {
        match self {
            Self::QuarantineFile { path, .. }
            | Self::RestoreFile { path, .. }
            | Self::AcceptBaseline { path } => Some(path),
            _ => None,
        }
    }

    pub fn is_destructive(&self) -> bool {
        matches!(
            self,
            Self::BanIp { .. }
                | Self::KillProcess { .. }
                | Self::FreezeProcess { .. }
                | Self::QuarantineFile { .. }
                | Self::RestoreFile { .. }
                | Self::Pause
        )
    }
}

fn short_path(path: &str) -> String {
    if path.chars().count() <= 48 {
        return path.to_string();
    }
    let tail: String = path
        .chars()
        .rev()
        .take(45)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("…{tail}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionState {
    Pending,
    Approved,
    Rejected,
    Executed,
    Failed,
    Expired,
    Simulated,
}

impl ActionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Executed => "executed",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Simulated => "simulated",
        }
    }

    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending | Self::Approved)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRequest {
    pub id: Uuid,
    /// First 8 bytes of `id` as hex; used inside compact callback tokens.
    pub short_id: String,
    pub kind: ActionKind,
    pub finding_id: Option<Uuid>,
    pub state: ActionState,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub requires_approval: bool,
    pub dry_run: bool,
    pub actor: String,
    pub result: Option<String>,
}

impl ActionRequest {
    pub fn new(
        kind: ActionKind,
        finding_id: Option<Uuid>,
        actor: impl Into<String>,
        approval_ttl: Duration,
        requires_approval: bool,
        dry_run: bool,
        now: DateTime<Utc>,
    ) -> Self {
        let id = Uuid::new_v4();
        let short_id = hex::encode(&id.as_bytes()[..8]);
        Self {
            id,
            short_id,
            kind,
            finding_id,
            state: if requires_approval {
                ActionState::Pending
            } else {
                ActionState::Approved
            },
            created_at: now,
            expires_at: now + approval_ttl,
            requires_approval,
            dry_run,
            actor: actor.into(),
            result: None,
        }
    }

    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at <= now
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind() -> ActionKind {
        ActionKind::BanIp {
            ip: "203.0.113.7".parse().unwrap(),
            duration_secs: Some(3600),
            reason: "ssh brute force".into(),
        }
    }

    #[test]
    fn short_id_is_sixteen_hex_chars() {
        let a = ActionRequest::new(
            kind(),
            None,
            "test",
            Duration::seconds(600),
            true,
            true,
            Utc::now(),
        );
        assert_eq!(a.short_id.len(), 16);
        assert!(hex::decode(&a.short_id).is_ok());
    }

    #[test]
    fn pending_state_when_approval_required() {
        let a = ActionRequest::new(
            kind(),
            None,
            "test",
            Duration::seconds(600),
            true,
            false,
            Utc::now(),
        );
        assert_eq!(a.state, ActionState::Pending);
        assert!(!a.is_expired(Utc::now()));
    }

    #[test]
    fn action_kind_roundtrips() {
        let json = serde_json::to_string(&kind()).unwrap();
        let back: ActionKind = serde_json::from_str(&json).unwrap();
        assert_eq!(back, kind());
        assert_eq!(back.target_ip().unwrap().to_string(), "203.0.113.7");
    }
}
