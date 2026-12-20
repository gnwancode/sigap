use std::fs;
use std::time::Duration;

use anyhow::{bail, Context};
use chrono::Utc;
use sigap_store::{FrozenRecord, Store, Vault, VaultRecord};

/// Read the kernel start time of a process (field 22 of /proc/<pid>/stat).
pub fn read_start_time(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    let mut fields = after_comm.split_whitespace();
    for _ in 0..19 {
        fields.next()?;
    }
    fields.next()?.parse().ok()
}

pub fn read_state(pid: u32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    after_comm.split_whitespace().next()?.chars().next()
}

pub fn process_comm(pid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|value| value.trim().to_string())
}

pub fn verify(pid: u32, expected_start: Option<u64>) -> anyhow::Result<u64> {
    let actual = read_start_time(pid).context("proses tidak ditemukan")?;
    if let Some(expected) = expected_start {
        if expected != actual {
            bail!("PID sudah dipakai ulang (start time berbeda)");
        }
    }
    Ok(actual)
}

#[cfg(unix)]
fn signal(pid: u32, signal: i32) -> anyhow::Result<()> {
    let result = unsafe { libc::kill(pid as i32, signal) };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub fn freeze(pid: u32, expected_start: Option<u64>) -> anyhow::Result<u64> {
    let start = verify(pid, expected_start)?;
    #[cfg(unix)]
    {
        signal(pid, libc::SIGSTOP)?;
        std::thread::sleep(Duration::from_millis(60));
        let state = read_state(pid).unwrap_or('?');
        if state != 'T' && state != 't' {
            bail!("proses tidak masuk status berhenti (state {state})");
        }
    }
    #[cfg(not(unix))]
    {
        bail!("freeze proses belum didukung di platform ini");
    }
    Ok(start)
}

pub fn resume(pid: u32, expected_start: Option<u64>) -> anyhow::Result<()> {
    verify(pid, expected_start)?;
    #[cfg(unix)]
    {
        signal(pid, libc::SIGCONT)?;
    }
    #[cfg(not(unix))]
    {
        bail!("resume proses belum didukung di platform ini");
    }
    Ok(())
}

pub fn kill(pid: u32, expected_start: Option<u64>) -> anyhow::Result<()> {
    verify(pid, expected_start)?;
    #[cfg(unix)]
    {
        signal(pid, libc::SIGKILL)?;
    }
    #[cfg(not(unix))]
    {
        bail!("kill proses belum didukung di platform ini");
    }
    Ok(())
}

pub fn snapshot(
    pid: u32,
    expected_start: Option<u64>,
    store: &Store,
    vault: &Vault,
) -> anyhow::Result<VaultRecord> {
    let start = verify(pid, expected_start)?;
    let comm = process_comm(pid).unwrap_or_default();
    let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| {
            bytes
                .split(|byte| *byte == 0)
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let ppid = fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| {
            let after = stat.rsplit_once(')')?.1;
            let mut fields = after.split_whitespace();
            fields.next()?; // state
            fields.next()?.parse::<u32>().ok()
        })
        .unwrap_or(0);
    let exe = fs::read_link(format!("/proc/{pid}/exe"))
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let exe_deleted = exe.contains("(deleted)");
    let cwd = fs::read_link(format!("/proc/{pid}/cwd"))
        .map(|path| path.display().to_string())
        .unwrap_or_default();
    let uids = fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("Uid:"))
                .map(str::to_string)
        })
        .unwrap_or_default();
    let fds = fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|entry| fs::read_link(entry.path()).ok())
                .map(|path| path.display().to_string())
                .take(50)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut exe_blob: Option<String> = None;
    if let Ok(bytes) = fs::read(format!("/proc/{pid}/exe")) {
        if bytes.len() <= 8 * 1024 * 1024 {
            if let Ok(record) = vault.put_bytes(
                &format!("proc:{pid}:exe"),
                &bytes,
                "binary",
                Some("process snapshot"),
            ) {
                exe_blob = Some(record.sha256);
            }
        }
    }

    let payload = serde_json::json!({
        "pid": pid,
        "start_time": start,
        "comm": comm,
        "ppid": ppid,
        "cmdline": cmdline,
        "exe": exe,
        "exe_deleted": exe_deleted,
        "exe_blob_sha256": exe_blob,
        "cwd": cwd,
        "uids": uids,
        "fds": fds,
        "captured_at": Utc::now(),
    });
    let bytes = serde_json::to_vec_pretty(&payload)?;
    let record = vault.put_bytes(
        &format!("proc:{pid}"),
        &bytes,
        "process-snapshot",
        Some(&format!("pid {pid} snapshot")),
    )?;

    let _ = store.append_audit(&sigap_store::AuditEntry {
        ts: Utc::now(),
        actor: "detector".into(),
        action: "process_snapshot".into(),
        target: format!("pid:{pid}"),
        outcome: "captured".into(),
        detail: record.sha256.clone(),
        prev_hash: String::new(),
        hash: String::new(),
    });

    Ok(record)
}

pub fn record_frozen(
    store: &Store,
    pid: u32,
    start_time: u64,
    action_id: &str,
    auto_resume_secs: u64,
) -> anyhow::Result<()> {
    let now = Utc::now();
    store.frozen_add(&FrozenRecord {
        pid,
        start_time,
        action_id: action_id.to_string(),
        created_at: now,
        expires_at: now + chrono::Duration::seconds(auto_resume_secs as i64),
    })?;
    Ok(())
}

/// Resume frozen processes whose deadline elapsed. Used by the daemon reaper.
pub fn resume_expired(store: &Store) -> anyhow::Result<Vec<u32>> {
    let mut resumed = Vec::new();
    for record in store.frozen_expired(Utc::now())? {
        if record.start_time != 0 && read_start_time(record.pid) != Some(record.start_time) {
            let _ = store.frozen_remove(record.pid);
            continue;
        }
        match resume(record.pid, Some(record.start_time)) {
            Ok(()) => {
                store.frozen_remove(record.pid)?;
                resumed.push(record.pid);
            }
            Err(err) => {
                tracing::warn!(pid = record.pid, error = %err, "cannot resume frozen process");
                let _ = store.frozen_remove(record.pid);
            }
        }
    }
    Ok(resumed)
}
