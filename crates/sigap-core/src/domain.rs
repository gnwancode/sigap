use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::action::ActionKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::Info => "[INFO]",
            Self::Low => "[LOW]",
            Self::Medium => "[MED]",
            Self::High => "[HIGH]",
            Self::Critical => "[CRIT]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum Subject {
    Ip(IpAddr),
    Path(String),
    Process(u32),
    Host,
    None,
}

impl Subject {
    pub fn label(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Path(p) => p.clone(),
            Self::Process(pid) => format!("pid {pid}"),
            Self::Host => "host".into(),
            Self::None => "-".into(),
        }
    }
}

impl std::fmt::Display for Subject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    pub detector: String,
    pub severity: Severity,
    /// 0-100 analyst confidence that this is a true positive.
    pub confidence: u8,
    pub title: String,
    pub detail: String,
    pub subject: Subject,
    pub evidence: serde_json::Value,
    pub dedup_key: String,
    pub created_at: DateTime<Utc>,
    /// Primary action proposed by the detector. The daemon still applies
    /// policy, guards and approval rules before execution.
    #[serde(default)]
    pub suggested_action: Option<ActionKind>,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        detector: impl Into<String>,
        severity: Severity,
        confidence: u8,
        title: impl Into<String>,
        detail: impl Into<String>,
        subject: Subject,
        evidence: serde_json::Value,
        dedup_key: impl Into<String>,
        created_at: DateTime<Utc>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            detector: detector.into(),
            severity,
            confidence,
            title: title.into(),
            detail: detail.into(),
            subject,
            evidence,
            dedup_key: dedup_key.into(),
            created_at,
            suggested_action: None,
        }
    }

    pub fn with_action(mut self, action: ActionKind) -> Self {
        self.suggested_action = Some(action);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering_is_stable() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert_eq!(Severity::High.rank(), 3);
    }

    #[test]
    fn subject_roundtrips_through_json() {
        let s = Subject::Ip("203.0.113.5".parse().unwrap());
        let json = serde_json::to_string(&s).unwrap();
        let back: Subject = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }
}
