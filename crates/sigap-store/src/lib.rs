//! Persistence for Sigap: findings, actions, approvals, audit trail, bans and
//! the never-ban whitelist. Backed by redb (pure Rust, single file, ACID).

pub mod vault;

pub use vault::{Vault, VaultError};

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sigap_core::{ActionKind, ActionRequest, ActionState, Finding};

const FINDINGS: TableDefinition<&str, &[u8]> = TableDefinition::new("findings");
const FINDINGS_INDEX: TableDefinition<&str, &str> = TableDefinition::new("findings_index");
const ACTIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("actions");
const ACTION_SHORT: TableDefinition<&str, &str> = TableDefinition::new("action_short");
const AUDIT: TableDefinition<&str, &[u8]> = TableDefinition::new("audit");
const WHITELIST: TableDefinition<&str, &[u8]> = TableDefinition::new("whitelist");
const BANS: TableDefinition<&str, &[u8]> = TableDefinition::new("bans");
const BAN_COUNTS: TableDefinition<&str, u64> = TableDefinition::new("ban_counts");
const SETTINGS: TableDefinition<&str, &str> = TableDefinition::new("settings");
const NONCES: TableDefinition<&str, u64> = TableDefinition::new("nonces");
const BASELINE: TableDefinition<&str, &[u8]> = TableDefinition::new("baseline");
const AUTH_EVENTS: TableDefinition<&str, &[u8]> = TableDefinition::new("auth_events");
const VAULT_META: TableDefinition<&str, &[u8]> = TableDefinition::new("vault_meta");
const CANARIES: TableDefinition<&str, &[u8]> = TableDefinition::new("canaries");
const CHAIN_META: TableDefinition<&str, &[u8]> = TableDefinition::new("chain_meta");
const FROZEN: TableDefinition<&str, &[u8]> = TableDefinition::new("frozen_processes");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanRecord {
    pub ip: IpAddr,
    pub backend: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub simulated: bool,
    pub action_id: String,
}

impl BanRecord {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|e| e <= now)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub net: IpNet,
    pub note: String,
    pub added_at: DateTime<Utc>,
    pub added_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: String,
    #[serde(default)]
    pub prev_hash: String,
    #[serde(default)]
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAuthEvent {
    pub ts: DateTime<Utc>,
    pub ip: std::net::IpAddr,
    pub user: Option<String>,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRecord {
    pub sha256: String,
    pub size: u64,
    pub origin_path: String,
    pub kind: String,
    pub created_at: DateTime<Utc>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryRecord {
    pub path: String,
    pub sha256: String,
    pub kind: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrozenRecord {
    pub pid: u32,
    pub start_time: u64,
    pub action_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ChainMeta {
    pub count: u64,
    pub head: String,
}

#[derive(Debug, Clone)]
pub struct ChainReport {
    pub entries: usize,
    pub head: String,
    pub ok: bool,
    pub first_bad: Option<String>,
    pub truncated: bool,
}

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineRecord {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub mode: u32,
    #[serde(default)]
    pub owner_uid: u32,
}

#[derive(Clone)]
pub struct Store {
    db: Arc<Database>,
    path: PathBuf,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let db = Database::create(&path).map_err(db_err)?;
        // Materialise every table up front so read paths never race creation.
        let txn = db.begin_write().map_err(db_err)?;
        {
            txn.open_table(FINDINGS).map_err(db_err)?;
            txn.open_table(FINDINGS_INDEX).map_err(db_err)?;
            txn.open_table(ACTIONS).map_err(db_err)?;
            txn.open_table(ACTION_SHORT).map_err(db_err)?;
            txn.open_table(AUDIT).map_err(db_err)?;
            txn.open_table(WHITELIST).map_err(db_err)?;
            txn.open_table(BANS).map_err(db_err)?;
            txn.open_table(BAN_COUNTS).map_err(db_err)?;
            txn.open_table(SETTINGS).map_err(db_err)?;
            txn.open_table(NONCES).map_err(db_err)?;
            txn.open_table(BASELINE).map_err(db_err)?;
            txn.open_table(AUTH_EVENTS).map_err(db_err)?;
            txn.open_table(VAULT_META).map_err(db_err)?;
            txn.open_table(CANARIES).map_err(db_err)?;
            txn.open_table(CHAIN_META).map_err(db_err)?;
            txn.open_table(FROZEN).map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        let store = Self {
            db: Arc::new(db),
            path,
        };
        store.backfill_audit_chain()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    // ---------------------------------------------------------------- findings

    pub fn insert_finding(&self, finding: &Finding) -> Result<(), StoreError> {
        let body = serde_json::to_vec(finding)?;
        let index_key = format!(
            "{:020}:{}",
            finding.created_at.timestamp_nanos_opt().unwrap_or(0),
            finding.id
        );
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut findings = txn.open_table(FINDINGS).map_err(db_err)?;
            findings
                .insert(finding.id.to_string().as_str(), body.as_slice())
                .map_err(db_err)?;
            let mut index = txn.open_table(FINDINGS_INDEX).map_err(db_err)?;
            index
                .insert(index_key.as_str(), finding.id.to_string().as_str())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn get_finding(&self, id: &str) -> Result<Option<Finding>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(FINDINGS).map_err(db_err)?;
        let raw = table.get(id).map_err(db_err)?.map(|v| v.value().to_vec());
        drop(table);
        match raw {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn recent_findings(&self, limit: usize) -> Result<Vec<Finding>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let index = txn.open_table(FINDINGS_INDEX).map_err(db_err)?;
        let mut keys = Vec::new();
        for item in index.iter().map_err(db_err)? {
            let (k, v) = item.map_err(db_err)?;
            keys.push((k.value().to_string(), v.value().to_string()));
        }
        drop(index);
        keys.sort_by(|a, b| b.0.cmp(&a.0));
        keys.truncate(limit);

        let findings = txn.open_table(FINDINGS).map_err(db_err)?;
        let mut out = Vec::new();
        for (_, id) in keys {
            if let Some(v) = findings.get(id.as_str()).map_err(db_err)? {
                out.push(serde_json::from_slice(v.value())?);
            }
        }
        Ok(out)
    }

    pub fn finding_count_since(&self, since: DateTime<Utc>) -> Result<usize, StoreError> {
        let threshold = format!("{:020}", since.timestamp_nanos_opt().unwrap_or(0));
        let txn = self.db.begin_read().map_err(db_err)?;
        let index = txn.open_table(FINDINGS_INDEX).map_err(db_err)?;
        let mut count = 0usize;
        for item in index.iter().map_err(db_err)? {
            let (k, _) = item.map_err(db_err)?;
            if k.value() >= threshold.as_str() {
                count += 1;
            }
        }
        Ok(count)
    }

    // ----------------------------------------------------------------- actions

    pub fn insert_action(&self, action: &ActionRequest) -> Result<(), StoreError> {
        let body = serde_json::to_vec(action)?;
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut actions = txn.open_table(ACTIONS).map_err(db_err)?;
            actions
                .insert(action.id.to_string().as_str(), body.as_slice())
                .map_err(db_err)?;
            let mut short = txn.open_table(ACTION_SHORT).map_err(db_err)?;
            short
                .insert(action.short_id.as_str(), action.id.to_string().as_str())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn save_action(&self, action: &ActionRequest) -> Result<(), StoreError> {
        let body = serde_json::to_vec(action)?;
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut actions = txn.open_table(ACTIONS).map_err(db_err)?;
            actions
                .insert(action.id.to_string().as_str(), body.as_slice())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn get_action(&self, short_hex: &str) -> Result<Option<ActionRequest>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let short = txn.open_table(ACTION_SHORT).map_err(db_err)?;
        let uuid = short
            .get(short_hex)
            .map_err(db_err)?
            .map(|v| v.value().to_string());
        drop(short);
        let Some(uuid) = uuid else {
            return Ok(None);
        };
        let actions = txn.open_table(ACTIONS).map_err(db_err)?;
        let raw = actions
            .get(uuid.as_str())
            .map_err(db_err)?
            .map(|v| v.value().to_vec());
        drop(actions);
        match raw {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn pending_actions(&self) -> Result<Vec<ActionRequest>, StoreError> {
        self.actions_where(|a| a.state == ActionState::Pending)
    }

    pub fn pending_ban_for(&self, ip: IpAddr) -> Result<Option<ActionRequest>, StoreError> {
        let mut matches = self.actions_where(|a| {
            a.state == ActionState::Pending
                && matches!(&a.kind, ActionKind::BanIp { ip: target, .. } if *target == ip)
        })?;
        Ok(matches.pop())
    }

    pub fn actions_where(
        &self,
        predicate: impl Fn(&ActionRequest) -> bool,
    ) -> Result<Vec<ActionRequest>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(ACTIONS).map_err(db_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (_, v) = item.map_err(db_err)?;
            let action: ActionRequest = serde_json::from_slice(v.value())?;
            if predicate(&action) {
                out.push(action);
            }
        }
        out.sort_by_key(|a| a.created_at);
        Ok(out)
    }

    /// Atomically validate and consume an approval: checks pending state,
    /// expiry and nonce uniqueness, records the nonce and marks it approved.
    pub fn consume_approval(
        &self,
        short_hex: &str,
        nonce_hex: &str,
        now: DateTime<Utc>,
    ) -> Result<ActionRequest, StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        let outcome: Result<ActionRequest, StoreError> = (|| {
            let uuid = {
                let short = txn.open_table(ACTION_SHORT).map_err(db_err)?;
                let found = short
                    .get(short_hex)
                    .map_err(db_err)?
                    .map(|v| v.value().to_string());
                found
            };
            let Some(uuid) = uuid else {
                return Err(StoreError::NotFound("action"));
            };
            let mut actions = txn.open_table(ACTIONS).map_err(db_err)?;
            let mut action: ActionRequest = {
                let guard = actions
                    .get(uuid.as_str())
                    .map_err(db_err)?
                    .ok_or(StoreError::NotFound("action"))?;
                serde_json::from_slice(guard.value())?
            };
            if action.state != ActionState::Pending {
                return Err(StoreError::NotPending);
            }
            if action.expires_at <= now {
                action.state = ActionState::Expired;
                action.result = Some("expired before approval".into());
                let body = serde_json::to_vec(&action)?;
                actions
                    .insert(uuid.as_str(), body.as_slice())
                    .map_err(db_err)?;
                return Err(StoreError::Expired);
            }
            {
                let mut nonces = txn.open_table(NONCES).map_err(db_err)?;
                if nonces.get(nonce_hex).map_err(db_err)?.is_some() {
                    return Err(StoreError::Replay);
                }
                nonces
                    .insert(nonce_hex, now.timestamp() as u64)
                    .map_err(db_err)?;
            }
            action.state = ActionState::Approved;
            let body = serde_json::to_vec(&action)?;
            actions
                .insert(uuid.as_str(), body.as_slice())
                .map_err(db_err)?;
            Ok(action)
        })();
        // Persist either the approval or an expiry transition before returning.
        txn.commit().map_err(db_err)?;
        outcome
    }

    pub fn set_action_state(
        &self,
        action: &mut ActionRequest,
        state: ActionState,
        result: Option<String>,
    ) -> Result<(), StoreError> {
        action.state = state;
        action.result = result;
        self.save_action(action)
    }

    // ------------------------------------------------------------------- audit

    pub fn append_audit(&self, entry: &AuditEntry) -> Result<(), StoreError> {
        let mut entry = entry.clone();
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut meta: ChainMeta = {
                let table = txn.open_table(CHAIN_META).map_err(db_err)?;
                let raw = table
                    .get("state")
                    .map_err(db_err)?
                    .map(|value| value.value().to_vec());
                drop(table);
                match raw {
                    Some(bytes) => serde_json::from_slice(&bytes)?,
                    None => ChainMeta {
                        count: 0,
                        head: GENESIS_HASH.to_string(),
                    },
                }
            };
            entry.prev_hash = meta.head.clone();
            entry.hash = audit_hash(&meta.head, &entry)?;

            let key = format!(
                "{:020}:{:010}",
                entry.ts.timestamp_nanos_opt().unwrap_or(0),
                rand_seq()
            );
            let body = serde_json::to_vec(&entry)?;
            {
                let mut table = txn.open_table(AUDIT).map_err(db_err)?;
                table
                    .insert(key.as_str(), body.as_slice())
                    .map_err(db_err)?;
            }
            meta.count = meta.count.saturating_add(1);
            meta.head = entry.hash.clone();
            let meta_body = serde_json::to_vec(&meta)?;
            let mut table = txn.open_table(CHAIN_META).map_err(db_err)?;
            table
                .insert("state", meta_body.as_slice())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(AUDIT).map_err(db_err)?;
        let mut rows = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (k, v) = item.map_err(db_err)?;
            rows.push((k.value().to_string(), v.value().to_vec()));
        }
        rows.sort_by(|a, b| b.0.cmp(&a.0));
        rows.truncate(limit);
        let mut out = Vec::new();
        for (_, bytes) in rows {
            out.push(serde_json::from_slice(&bytes)?);
        }
        Ok(out)
    }

    // --------------------------------------------------------------- whitelist

    // ------------------------------------------------------------------- chain

    pub fn audit_head(&self) -> Result<ChainMeta, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(CHAIN_META).map_err(db_err)?;
        let value = table
            .get("state")
            .map_err(db_err)?
            .map(|v| serde_json::from_slice(v.value()))
            .transpose()?;
        Ok(value.unwrap_or(ChainMeta {
            count: 0,
            head: GENESIS_HASH.to_string(),
        }))
    }

    pub fn verify_audit_chain(&self, limit: Option<usize>) -> Result<ChainReport, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(AUDIT).map_err(db_err)?;
        let mut head = GENESIS_HASH.to_string();
        let mut entries = 0usize;
        let mut ok = true;
        let mut first_bad = None;
        let mut truncated = false;
        for item in table.iter().map_err(db_err)? {
            let (key, value) = item.map_err(db_err)?;
            if let Some(limit) = limit {
                if entries >= limit {
                    truncated = true;
                    break;
                }
            }
            let entry: AuditEntry = serde_json::from_slice(value.value())?;
            let expected = audit_hash(&head, &entry)?;
            if entry.prev_hash != head || entry.hash != expected {
                ok = false;
                first_bad = Some(key.value().to_string());
                break;
            }
            head = entry.hash.clone();
            entries += 1;
        }
        Ok(ChainReport {
            entries,
            head,
            ok,
            first_bad,
            truncated,
        })
    }

    fn backfill_audit_chain(&self) -> Result<(), StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let has_meta = {
            let table = txn.open_table(CHAIN_META).map_err(db_err)?;
            table.get("state").map_err(db_err)?.is_some()
        };
        if has_meta {
            return Ok(());
        }
        let mut rows: Vec<(String, AuditEntry)> = Vec::new();
        {
            let table = txn.open_table(AUDIT).map_err(db_err)?;
            for item in table.iter().map_err(db_err)? {
                let (key, value) = item.map_err(db_err)?;
                let entry: AuditEntry = serde_json::from_slice(value.value())?;
                rows.push((key.value().to_string(), entry));
            }
        }
        drop(txn);

        let mut head = GENESIS_HASH.to_string();
        let mut updated = Vec::with_capacity(rows.len());
        for (key, mut entry) in rows {
            entry.prev_hash = head.clone();
            entry.hash = audit_hash(&head, &entry)?;
            head = entry.hash.clone();
            updated.push((key, entry));
        }
        let meta = ChainMeta {
            count: updated.len() as u64,
            head,
        };

        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(AUDIT).map_err(db_err)?;
            for (key, entry) in &updated {
                let body = serde_json::to_vec(entry)?;
                table
                    .insert(key.as_str(), body.as_slice())
                    .map_err(db_err)?;
            }
        }
        {
            let mut table = txn.open_table(CHAIN_META).map_err(db_err)?;
            let body = serde_json::to_vec(&meta)?;
            table.insert("state", body.as_slice()).map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        if !updated.is_empty() {
            tracing::info!(entries = updated.len(), "audit chain backfilled");
        }
        Ok(())
    }

    // -------------------------------------------------------------- auth events

    pub fn insert_auth_event(&self, event: &StoredAuthEvent) -> Result<(), StoreError> {
        let key = format!(
            "{:020}:{:010}",
            event.ts.timestamp_nanos_opt().unwrap_or(0),
            rand_seq()
        );
        let body = serde_json::to_vec(event)?;
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(AUTH_EVENTS).map_err(db_err)?;
            table
                .insert(key.as_str(), body.as_slice())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn auth_events_since(
        &self,
        since: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<StoredAuthEvent>, StoreError> {
        let threshold = format!("{:020}", since.timestamp_nanos_opt().unwrap_or(0));
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(AUTH_EVENTS).map_err(db_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (key, value) = item.map_err(db_err)?;
            if key.value() < threshold.as_str() {
                continue;
            }
            out.push(serde_json::from_slice(value.value())?);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    pub fn prune_auth_events(&self, older_than: DateTime<Utc>) -> Result<usize, StoreError> {
        let threshold = format!("{:020}", older_than.timestamp_nanos_opt().unwrap_or(0));
        let txn = self.db.begin_write().map_err(db_err)?;
        let removed = {
            let mut table = txn.open_table(AUTH_EVENTS).map_err(db_err)?;
            let mut keys = Vec::new();
            for item in table.iter().map_err(db_err)? {
                let (key, _) = item.map_err(db_err)?;
                let key = key.value().to_string();
                if key.as_str() < threshold.as_str() {
                    keys.push(key);
                } else {
                    break;
                }
            }
            for key in &keys {
                table.remove(key.as_str()).map_err(db_err)?;
            }
            keys.len()
        };
        txn.commit().map_err(db_err)?;
        Ok(removed)
    }

    pub fn auth_event_count(&self) -> Result<usize, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(AUTH_EVENTS).map_err(db_err)?;
        let mut count = 0usize;
        for item in table.iter().map_err(db_err)? {
            item.map_err(db_err)?;
            count += 1;
        }
        Ok(count)
    }

    // -------------------------------------------------------------- vault meta

    pub fn vault_put_meta(&self, record: &VaultRecord) -> Result<(), StoreError> {
        let body = serde_json::to_vec(record)?;
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(VAULT_META).map_err(db_err)?;
            table
                .insert(record.sha256.as_str(), body.as_slice())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn vault_get_meta(&self, sha: &str) -> Result<Option<VaultRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(VAULT_META).map_err(db_err)?;
        let raw = table.get(sha).map_err(db_err)?.map(|v| v.value().to_vec());
        drop(table);
        match raw {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn vault_list(&self) -> Result<Vec<VaultRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(VAULT_META).map_err(db_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (_, value) = item.map_err(db_err)?;
            out.push(serde_json::from_slice(value.value())?);
        }
        out.sort_by_key(|record: &VaultRecord| std::cmp::Reverse(record.created_at));
        Ok(out)
    }

    pub fn vault_records_for_path(&self, path: &str) -> Result<Vec<VaultRecord>, StoreError> {
        let mut out: Vec<VaultRecord> = self
            .vault_list()?
            .into_iter()
            .filter(|record| record.origin_path == path)
            .collect();
        out.sort_by_key(|record| std::cmp::Reverse(record.created_at));
        Ok(out)
    }

    pub fn vault_remove_meta(&self, sha: &str) -> Result<bool, StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        let removed = {
            let mut table = txn.open_table(VAULT_META).map_err(db_err)?;
            let existed = table.remove(sha).map_err(db_err)?.is_some();
            existed
        };
        txn.commit().map_err(db_err)?;
        Ok(removed)
    }

    // ----------------------------------------------------------------- canary

    pub fn canary_add(&self, record: &CanaryRecord) -> Result<(), StoreError> {
        let body = serde_json::to_vec(record)?;
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(CANARIES).map_err(db_err)?;
            table
                .insert(record.path.as_str(), body.as_slice())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn canary_remove(&self, path: &str) -> Result<bool, StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        let removed = {
            let mut table = txn.open_table(CANARIES).map_err(db_err)?;
            let existed = table.remove(path).map_err(db_err)?.is_some();
            existed
        };
        txn.commit().map_err(db_err)?;
        Ok(removed)
    }

    pub fn canary_get(&self, path: &str) -> Result<Option<CanaryRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(CANARIES).map_err(db_err)?;
        let raw = table.get(path).map_err(db_err)?.map(|v| v.value().to_vec());
        drop(table);
        match raw {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn canary_list(&self) -> Result<Vec<CanaryRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(CANARIES).map_err(db_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (_, value) = item.map_err(db_err)?;
            out.push(serde_json::from_slice(value.value())?);
        }
        out.sort_by(|a: &CanaryRecord, b| a.path.cmp(&b.path));
        Ok(out)
    }

    // ----------------------------------------------------------------- frozen

    pub fn frozen_add(&self, record: &FrozenRecord) -> Result<(), StoreError> {
        let body = serde_json::to_vec(record)?;
        let key = record.pid.to_string();
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(FROZEN).map_err(db_err)?;
            table
                .insert(key.as_str(), body.as_slice())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn frozen_remove(&self, pid: u32) -> Result<bool, StoreError> {
        let key = pid.to_string();
        let txn = self.db.begin_write().map_err(db_err)?;
        let removed = {
            let mut table = txn.open_table(FROZEN).map_err(db_err)?;
            let existed = table.remove(key.as_str()).map_err(db_err)?.is_some();
            existed
        };
        txn.commit().map_err(db_err)?;
        Ok(removed)
    }

    pub fn frozen_list(&self) -> Result<Vec<FrozenRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(FROZEN).map_err(db_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (_, value) = item.map_err(db_err)?;
            out.push(serde_json::from_slice(value.value())?);
        }
        out.sort_by_key(|record: &FrozenRecord| record.created_at);
        Ok(out)
    }

    pub fn frozen_expired(&self, now: DateTime<Utc>) -> Result<Vec<FrozenRecord>, StoreError> {
        Ok(self
            .frozen_list()?
            .into_iter()
            .filter(|record| record.expires_at <= now)
            .collect())
    }

    // --------------------------------------------------------------- baseline

    pub fn baseline_put_batch(&self, records: &[BaselineRecord]) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(BASELINE).map_err(db_err)?;
            for record in records {
                let body = serde_json::to_vec(record)?;
                table
                    .insert(record.path.as_str(), body.as_slice())
                    .map_err(db_err)?;
            }
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn baseline_remove(&self, path: &str) -> Result<bool, StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        let removed = {
            let mut table = txn.open_table(BASELINE).map_err(db_err)?;
            let existed = table.remove(path).map_err(db_err)?.is_some();
            existed
        };
        txn.commit().map_err(db_err)?;
        Ok(removed)
    }

    pub fn whitelist_add(&self, entry: &WhitelistEntry) -> Result<(), StoreError> {
        let body = serde_json::to_vec(entry)?;
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(WHITELIST).map_err(db_err)?;
            table
                .insert(entry.net.to_string().as_str(), body.as_slice())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn whitelist_remove(&self, net: &str) -> Result<bool, StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        let removed = {
            let mut table = txn.open_table(WHITELIST).map_err(db_err)?;
            let existed = table.remove(net).map_err(db_err)?.is_some();
            existed
        };
        txn.commit().map_err(db_err)?;
        Ok(removed)
    }

    pub fn whitelist(&self) -> Result<Vec<WhitelistEntry>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(WHITELIST).map_err(db_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (_, v) = item.map_err(db_err)?;
            out.push(serde_json::from_slice(v.value())?);
        }
        out.sort_by_key(|e: &WhitelistEntry| e.added_at);
        Ok(out)
    }

    pub fn is_whitelisted(&self, ip: IpAddr) -> Result<Option<String>, StoreError> {
        for entry in self.whitelist()? {
            if entry.net.contains(&ip) {
                return Ok(Some(entry.net.to_string()));
            }
        }
        Ok(None)
    }

    // -------------------------------------------------------------------- bans

    pub fn ban_upsert(&self, record: &BanRecord) -> Result<(), StoreError> {
        let body = serde_json::to_vec(record)?;
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(BANS).map_err(db_err)?;
            table
                .insert(record.ip.to_string().as_str(), body.as_slice())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn ban_remove(&self, ip: IpAddr) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(BANS).map_err(db_err)?;
            table.remove(ip.to_string().as_str()).map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn bans(&self) -> Result<Vec<BanRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(BANS).map_err(db_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (_, v) = item.map_err(db_err)?;
            out.push(serde_json::from_slice(v.value())?);
        }
        out.sort_by_key(|b: &BanRecord| b.created_at);
        Ok(out)
    }

    pub fn get_ban(&self, ip: IpAddr) -> Result<Option<BanRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(BANS).map_err(db_err)?;
        let raw = table
            .get(ip.to_string().as_str())
            .map_err(db_err)?
            .map(|v| v.value().to_vec());
        drop(table);
        match raw {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Existing ban count for escalation. Counts only completed bans.
    pub fn ban_count(&self, ip: IpAddr) -> Result<u64, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(BAN_COUNTS).map_err(db_err)?;
        let value = table
            .get(ip.to_string().as_str())
            .map_err(db_err)?
            .map(|v| v.value())
            .unwrap_or(0);
        Ok(value)
    }

    pub fn bump_ban_count(&self, ip: IpAddr) -> Result<u64, StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        let next = {
            let mut table = txn.open_table(BAN_COUNTS).map_err(db_err)?;
            let current = table
                .get(ip.to_string().as_str())
                .map_err(db_err)?
                .map(|v| v.value())
                .unwrap_or(0);
            let next = current.saturating_add(1);
            table
                .insert(ip.to_string().as_str(), next)
                .map_err(db_err)?;
            next
        };
        txn.commit().map_err(db_err)?;
        Ok(next)
    }

    // ---------------------------------------------------------------- settings

    pub fn setting_get(&self, key: &str) -> Result<Option<String>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(SETTINGS).map_err(db_err)?;
        let value = table
            .get(key)
            .map_err(db_err)?
            .map(|v| v.value().to_string());
        Ok(value)
    }

    pub fn setting_set(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(SETTINGS).map_err(db_err)?;
            table.insert(key, value).map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    // ---------------------------------------------------------------- baseline

    pub fn baseline_put(&self, record: &BaselineRecord) -> Result<(), StoreError> {
        let body = serde_json::to_vec(record)?;
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(BASELINE).map_err(db_err)?;
            table
                .insert(record.path.as_str(), body.as_slice())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn baseline_get(&self, path: &str) -> Result<Option<BaselineRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(BASELINE).map_err(db_err)?;
        let raw = table.get(path).map_err(db_err)?.map(|v| v.value().to_vec());
        drop(table);
        match raw {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn baseline_all(&self) -> Result<Vec<BaselineRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(BASELINE).map_err(db_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (_, v) = item.map_err(db_err)?;
            out.push(serde_json::from_slice(v.value())?);
        }
        Ok(out)
    }
}

#[derive(Serialize)]
struct AuditHashInput<'a> {
    ts: &'a DateTime<Utc>,
    actor: &'a str,
    action: &'a str,
    target: &'a str,
    outcome: &'a str,
    detail: &'a str,
    prev_hash: &'a str,
}

fn audit_hash(prev: &str, entry: &AuditEntry) -> Result<String, StoreError> {
    let input = AuditHashInput {
        ts: &entry.ts,
        actor: &entry.actor,
        action: &entry.action,
        target: &entry.target,
        outcome: &entry.outcome,
        detail: &entry.detail,
        prev_hash: prev,
    };
    let bytes = serde_json::to_vec(&input)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn rand_seq() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

fn db_err(e: impl std::fmt::Display) -> StoreError {
    StoreError::Db(e.to_string())
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not found: {0}")]
    NotFound(&'static str),
    #[error("action is not pending")]
    NotPending,
    #[error("approval token was already used")]
    Replay,
    #[error("approval token expired")]
    Expired,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use sigap_core::{Severity, Subject};

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("test.db")).unwrap();
        (dir, store)
    }

    fn finding() -> Finding {
        Finding::new(
            "auth",
            Severity::Medium,
            80,
            "brute force",
            "detail",
            Subject::Ip("203.0.113.9".parse().unwrap()),
            serde_json::json!({"count": 6}),
            "auth:203.0.113.9",
            Utc::now(),
        )
    }

    #[test]
    fn findings_roundtrip_and_count() {
        let (_dir, store) = store();
        let f = finding();
        store.insert_finding(&f).unwrap();
        assert_eq!(store.recent_findings(10).unwrap().len(), 1);
        assert_eq!(
            store
                .finding_count_since(Utc::now() - Duration::hours(1))
                .unwrap(),
            1
        );
        assert_eq!(
            store.get_finding(&f.id.to_string()).unwrap().unwrap().id,
            f.id
        );
    }

    #[test]
    fn approval_is_single_use_and_expires() {
        let (_dir, store) = store();
        let action = ActionRequest::new(
            ActionKind::BanIp {
                ip: "203.0.113.9".parse().unwrap(),
                duration_secs: Some(60),
                reason: "test".into(),
            },
            None,
            "test",
            Duration::seconds(60),
            true,
            true,
            Utc::now(),
        );
        store.insert_action(&action).unwrap();

        let approved = store
            .consume_approval(&action.short_id, "aabbccdd", Utc::now())
            .unwrap();
        assert_eq!(approved.state, ActionState::Approved);
        assert_eq!(
            store
                .consume_approval(&action.short_id, "aabbccdd", Utc::now())
                .unwrap_err()
                .to_string(),
            "action is not pending"
        );
        assert_eq!(
            store
                .consume_approval(&action.short_id, "11223344", Utc::now())
                .unwrap_err()
                .to_string(),
            "action is not pending"
        );
    }

    #[test]
    fn expired_approval_transitions_state() {
        let (_dir, store) = store();
        let action = ActionRequest::new(
            ActionKind::BanIp {
                ip: "203.0.113.10".parse().unwrap(),
                duration_secs: None,
                reason: "test".into(),
            },
            None,
            "test",
            Duration::seconds(1),
            true,
            true,
            Utc::now() - Duration::seconds(10),
        );
        store.insert_action(&action).unwrap();
        assert!(store
            .consume_approval(&action.short_id, "deadbeef", Utc::now())
            .is_err());
        let reloaded = store.get_action(&action.short_id).unwrap().unwrap();
        assert_eq!(reloaded.state, ActionState::Expired);
    }

    #[test]
    fn nonce_replay_is_blocked() {
        let (_dir, store) = store();
        let a = ActionRequest::new(
            ActionKind::BanIp {
                ip: "203.0.113.11".parse().unwrap(),
                duration_secs: None,
                reason: "test".into(),
            },
            None,
            "test",
            Duration::seconds(600),
            true,
            true,
            Utc::now(),
        );
        store.insert_action(&a).unwrap();
        store
            .consume_approval(&a.short_id, "00112233", Utc::now())
            .unwrap();

        // A second action reusing the same nonce must be rejected.
        let b = ActionRequest::new(
            ActionKind::BanIp {
                ip: "203.0.113.12".parse().unwrap(),
                duration_secs: None,
                reason: "test".into(),
            },
            None,
            "test",
            Duration::seconds(600),
            true,
            true,
            Utc::now(),
        );
        store.insert_action(&b).unwrap();
        assert_eq!(
            store
                .consume_approval(&b.short_id, "00112233", Utc::now())
                .unwrap_err()
                .to_string(),
            "approval token was already used"
        );
    }

    #[test]
    fn whitelist_and_bans() {
        let (_dir, store) = store();
        let entry = WhitelistEntry {
            net: "10.0.0.0/8".parse().unwrap(),
            note: "lan".into(),
            added_at: Utc::now(),
            added_by: "test".into(),
        };
        store.whitelist_add(&entry).unwrap();
        assert_eq!(
            store.is_whitelisted("10.9.8.7".parse().unwrap()).unwrap(),
            Some("10.0.0.0/8".to_string())
        );
        assert!(store
            .is_whitelisted("8.8.8.8".parse().unwrap())
            .unwrap()
            .is_none());

        let ip = "203.0.113.20".parse().unwrap();
        store
            .ban_upsert(&BanRecord {
                ip,
                backend: "dry-run".into(),
                reason: "test".into(),
                created_at: Utc::now(),
                expires_at: None,
                simulated: true,
                action_id: "x".into(),
            })
            .unwrap();
        assert_eq!(store.bans().unwrap().len(), 1);
        assert_eq!(store.bump_ban_count(ip).unwrap(), 1);
        assert_eq!(store.ban_count(ip).unwrap(), 1);
        store.ban_remove(ip).unwrap();
        assert!(store.get_ban(ip).unwrap().is_none());
    }

    #[test]
    fn settings_roundtrip() {
        let (_dir, store) = store();
        assert!(store.setting_get("mode").unwrap().is_none());
        store.setting_set("mode", "confirm").unwrap();
        assert_eq!(
            store.setting_get("mode").unwrap().as_deref(),
            Some("confirm")
        );
    }

    fn audit_entry(index: usize) -> AuditEntry {
        AuditEntry {
            ts: Utc::now(),
            actor: "tester".into(),
            action: "test".into(),
            target: "target".into(),
            outcome: "ok".into(),
            detail: format!("entry {index}"),
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn audit_chain_detects_tampering() {
        let (_dir, store) = store();
        for index in 0..3 {
            store.append_audit(&audit_entry(index)).unwrap();
        }
        let report = store.verify_audit_chain(None).unwrap();
        assert!(report.ok);
        assert_eq!(report.entries, 3);

        {
            let txn = store.db.begin_write().unwrap();
            {
                let mut table = txn.open_table(AUDIT).unwrap();
                let mut rows = Vec::new();
                for item in table.iter().unwrap() {
                    let (key, value) = item.unwrap();
                    rows.push((key.value().to_string(), value.value().to_vec()));
                }
                let (key, body) = rows.into_iter().next().unwrap();
                let mut entry: AuditEntry = serde_json::from_slice(&body).unwrap();
                entry.detail = "tampered".into();
                let body = serde_json::to_vec(&entry).unwrap();
                table.insert(key.as_str(), body.as_slice()).unwrap();
            }
            txn.commit().unwrap();
        }

        let report = store.verify_audit_chain(None).unwrap();
        assert!(!report.ok);
        assert!(report.first_bad.is_some());
    }

    #[test]
    fn audit_chain_backfills_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chain.db");
        {
            let store = Store::open(&path).unwrap();
            store.append_audit(&audit_entry(1)).unwrap();
            store.append_audit(&audit_entry(2)).unwrap();
            let txn = store.db.begin_write().unwrap();
            {
                let mut table = txn.open_table(CHAIN_META).unwrap();
                table.remove("state").unwrap();
            }
            txn.commit().unwrap();
        }

        let store = Store::open(&path).unwrap();
        let report = store.verify_audit_chain(None).unwrap();
        assert!(report.ok);
        assert_eq!(report.entries, 2);
    }

    #[test]
    fn auth_events_persist_and_prune() {
        let (_dir, store) = store();
        let now = Utc::now();
        let offsets = [2 * 86_400, 2 * 3_600, 0];
        for (index, offset) in offsets.iter().enumerate() {
            store
                .insert_auth_event(&StoredAuthEvent {
                    ts: now - Duration::seconds(*offset),
                    ip: format!("203.0.113.{}", index + 1).parse().unwrap(),
                    user: Some("root".into()),
                    outcome: "failed_password".into(),
                })
                .unwrap();
        }
        assert_eq!(store.auth_event_count().unwrap(), 3);
        let recent = store
            .auth_events_since(now - Duration::hours(1), 100)
            .unwrap();
        assert_eq!(recent.len(), 1);
        let removed = store.prune_auth_events(now - Duration::hours(1)).unwrap();
        assert_eq!(removed, 2);
        assert_eq!(store.auth_event_count().unwrap(), 1);
    }
}
