use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::OnceLock;

use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sigap_core::{Finding, Severity, Subject};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthOutcome {
    FailedPassword,
    InvalidUser,
    PamFailure,
    Accepted,
}

impl AuthOutcome {
    pub fn is_failure(self) -> bool {
        !matches!(self, Self::Accepted)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FailedPassword => "failed_password",
            Self::InvalidUser => "invalid_user",
            Self::PamFailure => "pam_failure",
            Self::Accepted => "accepted",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthEvent {
    pub ts: DateTime<Utc>,
    pub ip: IpAddr,
    pub user: Option<String>,
    pub outcome: AuthOutcome,
    pub raw: String,
}

fn re_failed() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+",
        )
        .expect("valid regex")
    })
}

fn re_invalid() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+")
            .expect("valid regex")
    })
}

fn re_pam() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"authentication failure;.*?rhost=(?P<ip>[0-9a-fA-F:.]+)").expect("valid regex")
    })
}

fn re_accepted() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+",
        )
        .expect("valid regex")
    })
}

/// Parse one sshd/pam log line. Returns `None` for unrelated lines.
pub fn parse_line(line: &str) -> Option<AuthEvent> {
    let line = line.trim_end();
    let (outcome, caps) = if let Some(c) = re_failed().captures(line) {
        let outcome = if line.contains("invalid user") {
            AuthOutcome::InvalidUser
        } else {
            AuthOutcome::FailedPassword
        };
        (outcome, c)
    } else if let Some(c) = re_invalid().captures(line) {
        (AuthOutcome::InvalidUser, c)
    } else if let Some(c) = re_pam().captures(line) {
        (AuthOutcome::PamFailure, c)
    } else {
        let c = re_accepted().captures(line)?;
        (AuthOutcome::Accepted, c)
    };

    let ip: IpAddr = caps.name("ip")?.as_str().parse().ok()?;
    let user = caps.name("user").map(|m| m.as_str().to_string());
    Some(AuthEvent {
        ts: Utc::now(),
        ip,
        user,
        outcome,
        raw: line.to_string(),
    })
}

#[derive(Debug, Clone)]
pub struct AuthDetector {
    window: Duration,
    threshold: u32,
    failures: HashMap<IpAddr, VecDeque<DateTime<Utc>>>,
}

impl AuthDetector {
    pub fn new(window_secs: u64, threshold: u32) -> Self {
        Self {
            window: Duration::seconds(window_secs.max(1) as i64),
            threshold: threshold.max(1),
            failures: HashMap::new(),
        }
    }

    /// Feed one event; returns a finding when a threshold is crossed.
    pub fn observe(&mut self, event: &AuthEvent) -> Option<Finding> {
        let long_window = self.window * 10;
        let bucket = self.failures.entry(event.ip).or_default();
        while let Some(front) = bucket.front() {
            if event.ts - *front > long_window {
                bucket.pop_front();
            } else {
                break;
            }
        }

        match event.outcome {
            AuthOutcome::Accepted => {
                let recent = bucket
                    .iter()
                    .filter(|ts| event.ts - **ts <= long_window)
                    .count();
                if recent < self.threshold as usize {
                    return None;
                }
                let evidence = serde_json::json!({
                    "ip": event.ip.to_string(),
                    "user": event.user,
                    "prior_failures": recent,
                    "window_secs": long_window.num_seconds(),
                    "raw": event.raw,
                    "signal": "success_after_failures",
                });
                Some(Finding::new(
                    "auth",
                    Severity::High,
                    90,
                    "Login berhasil setelah percobaan gagal berulang",
                    format!(
                        "{} login sebagai '{}' setelah {} kegagalan dalam {} menit. Periksa apakah kredensial bocor.",
                        event.ip,
                        event.user.as_deref().unwrap_or("?"),
                        recent,
                        long_window.num_minutes()
                    ),
                    Subject::Ip(event.ip),
                    evidence,
                    format!("auth-success:{}", event.ip),
                    event.ts,
                ))
            }
            _ => {
                bucket.push_back(event.ts);
                let count = bucket
                    .iter()
                    .filter(|ts| event.ts - **ts <= self.window)
                    .count() as u32;
                if count < self.threshold {
                    return None;
                }
                let severity = if count >= self.threshold.saturating_mul(4) {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let confidence = if severity == Severity::High { 92 } else { 82 };
                let evidence = serde_json::json!({
                    "ip": event.ip.to_string(),
                    "user": event.user,
                    "failures_in_window": count,
                    "window_secs": self.window.num_seconds(),
                    "outcome": event.outcome.as_str(),
                    "raw": event.raw,
                });
                Some(Finding::new(
                    "auth",
                    severity,
                    confidence,
                    "Percobaan login gagal berulang (brute force)",
                    format!(
                        "{} kegagalan login dari {} dalam {} detik (user terakhir: '{}').",
                        count,
                        event.ip,
                        self.window.num_seconds(),
                        event.user.as_deref().unwrap_or("?")
                    ),
                    Subject::Ip(event.ip),
                    evidence,
                    format!("auth-fail:{}", event.ip),
                    event.ts,
                ))
            }
        }
    }

    pub fn failure_count(&self, ip: IpAddr, now: DateTime<Utc>) -> usize {
        self.failures
            .get(&ip)
            .map(|b| b.iter().filter(|ts| now - **ts <= self.window).count())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ip: &str, ts: DateTime<Utc>) -> AuthEvent {
        AuthEvent {
            ts,
            ip: ip.parse().unwrap(),
            user: Some("root".into()),
            outcome: AuthOutcome::FailedPassword,
            raw: "Failed password for root from 203.0.113.9 port 4444 ssh2".into(),
        }
    }

    #[test]
    fn parses_common_sshd_lines() {
        let e = parse_line(
            "Nov  1 01:02:03 host sshd[123]: Failed password for invalid user admin from 203.0.113.9 port 50122 ssh2",
        )
        .unwrap();
        assert_eq!(e.outcome, AuthOutcome::InvalidUser);
        assert_eq!(e.ip.to_string(), "203.0.113.9");
        assert_eq!(e.user.as_deref(), Some("admin"));

        let e = parse_line(
            "Nov  1 01:02:04 host sshd[123]: Accepted publickey for deploy from 2001:db8::5 port 22 ssh2",
        )
        .unwrap();
        assert_eq!(e.outcome, AuthOutcome::Accepted);
        assert_eq!(e.ip.to_string(), "2001:db8::5");

        let e = parse_line(
            "Nov  1 01:02:05 host sshd[123]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.4  user=root",
        )
        .unwrap();
        assert_eq!(e.outcome, AuthOutcome::PamFailure);
        assert_eq!(e.ip.to_string(), "198.51.100.4");
    }

    #[test]
    fn ignores_unrelated_lines() {
        assert!(parse_line("Nov  1 01:02:03 host systemd[1]: Started Session 1.").is_none());
        assert!(parse_line("").is_none());
    }

    #[test]
    fn threshold_triggers_medium_then_high() {
        let mut det = AuthDetector::new(60, 5);
        let base = Utc::now();
        for i in 0..4 {
            assert!(det
                .observe(&ev("203.0.113.9", base + Duration::seconds(i)))
                .is_none());
        }
        let f = det
            .observe(&ev("203.0.113.9", base + Duration::seconds(5)))
            .unwrap();
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.dedup_key, "auth-fail:203.0.113.9");

        for i in 6..20 {
            det.observe(&ev("203.0.113.9", base + Duration::seconds(i)));
        }
        let f = det
            .observe(&ev("203.0.113.9", base + Duration::seconds(20)))
            .unwrap();
        assert_eq!(f.severity, Severity::High);
    }

    #[test]
    fn window_expiry_resets_count() {
        let mut det = AuthDetector::new(60, 3);
        let base = Utc::now();
        det.observe(&ev("203.0.113.9", base));
        det.observe(&ev("203.0.113.9", base + Duration::seconds(1)));
        assert!(det
            .observe(&ev("203.0.113.9", base + Duration::seconds(120)))
            .is_none());
        assert_eq!(
            det.failure_count(
                "203.0.113.9".parse().unwrap(),
                base + Duration::seconds(120)
            ),
            1
        );
    }

    #[test]
    fn success_after_failures_is_flagged() {
        let mut det = AuthDetector::new(60, 3);
        let base = Utc::now();
        for i in 0..3 {
            det.observe(&ev("203.0.113.9", base + Duration::seconds(i)));
        }
        let mut ok = ev("203.0.113.9", base + Duration::seconds(4));
        ok.outcome = AuthOutcome::Accepted;
        let f = det.observe(&ok).unwrap();
        assert_eq!(f.severity, Severity::High);
        assert!(f.dedup_key.starts_with("auth-success:"));
    }
}
