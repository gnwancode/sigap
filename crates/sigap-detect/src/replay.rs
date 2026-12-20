use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::auth::{AuthDetector, AuthEvent, AuthOutcome};

#[derive(Debug, Clone, Serialize)]
pub struct ReplayEvent {
    pub ts: DateTime<Utc>,
    pub ip: IpAddr,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub ip: IpAddr,
    pub failures: usize,
    pub would_ban: bool,
    pub protected: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ReplayStats {
    pub events: usize,
    pub failures: usize,
    pub accepted: usize,
    pub unique_ips: usize,
    pub findings: usize,
    pub would_ban: usize,
    pub protected: usize,
    pub candidates: Vec<Candidate>,
}

fn outcome_from(raw: &str) -> AuthOutcome {
    match raw {
        "invalid_user" => AuthOutcome::InvalidUser,
        "pam_failure" => AuthOutcome::PamFailure,
        "accepted" => AuthOutcome::Accepted,
        _ => AuthOutcome::FailedPassword,
    }
}

/// Pure simulation: no findings or actions are persisted.
pub fn simulate(
    events: &[ReplayEvent],
    window_secs: u64,
    threshold: u32,
    is_protected: impl Fn(IpAddr) -> bool,
) -> ReplayStats {
    let mut ordered = events.to_vec();
    ordered.sort_by_key(|event| event.ts);

    let mut detector = AuthDetector::new(window_secs, threshold);
    let mut stats = ReplayStats {
        events: ordered.len(),
        ..Default::default()
    };
    let mut failures: HashMap<IpAddr, usize> = HashMap::new();
    let mut banned: HashSet<IpAddr> = HashSet::new();
    let mut ips: HashSet<IpAddr> = HashSet::new();
    let mut protected_ips: HashSet<IpAddr> = HashSet::new();

    for event in &ordered {
        ips.insert(event.ip);
        let outcome = outcome_from(&event.outcome);
        if outcome == AuthOutcome::Accepted {
            stats.accepted += 1;
        } else {
            stats.failures += 1;
            *failures.entry(event.ip).or_insert(0) += 1;
        }
        let auth_event = AuthEvent {
            ts: event.ts,
            ip: event.ip,
            user: None,
            outcome,
            raw: String::new(),
        };
        if let Some(finding) = detector.observe(&auth_event) {
            stats.findings += 1;
            if finding.dedup_key.starts_with("auth-fail:") && !banned.contains(&event.ip) {
                banned.insert(event.ip);
                stats.would_ban += 1;
                if is_protected(event.ip) {
                    protected_ips.insert(event.ip);
                    stats.protected += 1;
                }
            }
        }
    }

    stats.unique_ips = ips.len();
    let mut candidates: Vec<Candidate> = failures
        .into_iter()
        .map(|(ip, count)| Candidate {
            ip,
            failures: count,
            would_ban: banned.contains(&ip),
            protected: protected_ips.contains(&ip),
        })
        .collect();
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.failures));
    candidates.truncate(10);
    stats.candidates = candidates;
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn event(ip: &str, index: i64, outcome: &str) -> ReplayEvent {
        ReplayEvent {
            ts: Utc::now() + Duration::seconds(index),
            ip: ip.parse().unwrap(),
            outcome: outcome.into(),
        }
    }

    #[test]
    fn simulates_threshold_and_guard() {
        let mut events = Vec::new();
        for index in 0..6 {
            events.push(event("203.0.113.9", index, "failed_password"));
        }
        for index in 0..6 {
            events.push(event("10.0.0.5", 10 + index, "failed_password"));
        }
        let stats = simulate(&events, 60, 5, |ip| ip.to_string().starts_with("10."));
        assert_eq!(stats.would_ban, 2);
        assert_eq!(stats.protected, 1);
        assert_eq!(stats.unique_ips, 2);
        assert!(stats.findings >= 2);
    }

    #[test]
    fn no_action_below_threshold() {
        let events = vec![event("203.0.113.9", 0, "failed_password")];
        let stats = simulate(&events, 60, 5, |_| false);
        assert_eq!(stats.findings, 0);
        assert_eq!(stats.would_ban, 0);
    }
}
