use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context};
use sigap_core::{AuthConfig, AuthSourceKind};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::auth::{parse_line, AuthEvent};

enum Resolved {
    File {
        path: PathBuf,
        from_start: bool,
    },
    Journald {
        units: Vec<String>,
        from_start: bool,
    },
}

/// Start the configured authentication log source. Returns a task that ends
/// when cancelled or when the source can no longer be read.
pub fn spawn_auth_source(
    cfg: &AuthConfig,
    tx: mpsc::Sender<AuthEvent>,
    cancel: CancellationToken,
) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    match resolve(cfg)? {
        Resolved::File { path, from_start } => Ok(tokio::spawn(async move {
            FileTail { path, from_start }.run(tx, cancel).await
        })),
        Resolved::Journald { units, from_start } => Ok(tokio::spawn(async move {
            run_journald(units, from_start, tx, cancel).await
        })),
    }
}

fn resolve(cfg: &AuthConfig) -> anyhow::Result<Resolved> {
    let existing = cfg.log_paths.iter().map(PathBuf::from).find(|p| p.exists());

    match cfg.source {
        AuthSourceKind::File => {
            if let Some(path) = existing {
                Ok(Resolved::File {
                    path,
                    from_start: cfg.from_start,
                })
            } else if let Some(first) = cfg.log_paths.first() {
                // Wait for the file to appear (useful on minimal images).
                Ok(Resolved::File {
                    path: PathBuf::from(first),
                    from_start: cfg.from_start,
                })
            } else {
                bail!("auth.source=file but auth.log_paths is empty")
            }
        }
        AuthSourceKind::Journald => Ok(Resolved::Journald {
            units: cfg.journald_units.clone(),
            from_start: cfg.from_start,
        }),
        AuthSourceKind::Auto => {
            if let Some(path) = existing {
                Ok(Resolved::File {
                    path,
                    from_start: cfg.from_start,
                })
            } else if journalctl_available() {
                Ok(Resolved::Journald {
                    units: cfg.journald_units.clone(),
                    from_start: cfg.from_start,
                })
            } else if let Some(first) = cfg.log_paths.first() {
                Ok(Resolved::File {
                    path: PathBuf::from(first),
                    from_start: cfg.from_start,
                })
            } else {
                bail!("no auth log source available (no log file, no journalctl)")
            }
        }
    }
}

fn journalctl_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        let Some(paths) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&paths).any(|dir| dir.join("journalctl").is_file())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

struct FileTail {
    path: PathBuf,
    from_start: bool,
}

impl FileTail {
    async fn run(
        self,
        tx: mpsc::Sender<AuthEvent>,
        cancel: CancellationToken,
    ) -> anyhow::Result<()> {
        use std::io::{BufRead, BufReader, Seek, SeekFrom};

        let mut position: u64 = 0;
        let mut initialized = false;
        let mut last_inode: Option<u64> = None;
        tracing::info!(path = %self.path.display(), "tailing auth log");

        loop {
            if cancel.is_cancelled() {
                return Ok(());
            }
            match std::fs::File::open(&self.path) {
                Ok(file) => {
                    let meta = file.metadata().ok();
                    let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                    #[cfg(unix)]
                    let inode = {
                        use std::os::unix::fs::MetadataExt;
                        meta.as_ref().map(|m| m.ino())
                    };
                    #[cfg(not(unix))]
                    let inode: Option<u64> = None;

                    if !initialized {
                        position = if self.from_start { 0 } else { len };
                        initialized = true;
                        last_inode = inode;
                    } else if len < position || (inode.is_some() && last_inode != inode) {
                        tracing::info!(path = %self.path.display(), "auth log rotated; restarting at beginning");
                        position = 0;
                        last_inode = inode;
                    }

                    if let Ok(mut handle) = file.try_clone() {
                        let _ = handle.seek(SeekFrom::Start(position));
                        let mut reader = BufReader::new(handle);
                        let mut line = String::new();
                        let mut since_yield = 0usize;
                        loop {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if !line.ends_with('\n') {
                                        // Wait for the writer to finish this line.
                                        break;
                                    }
                                    position += n as u64;
                                    if let Some(event) = parse_line(&line) {
                                        if tx.send(event).await.is_err() {
                                            return Ok(());
                                        }
                                    }
                                    since_yield += 1;
                                    if since_yield >= 200 {
                                        since_yield = 0;
                                        tokio::task::yield_now().await;
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "auth log read error");
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(path = %self.path.display(), error = %err, "auth log not readable yet");
                }
            }

            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_millis(400)) => {}
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_journald(
    units: Vec<String>,
    from_start: bool,
    tx: mpsc::Sender<AuthEvent>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let mut cmd = Command::new("journalctl");
    cmd.arg("-f").arg("-o").arg("cat");
    if !from_start {
        cmd.arg("-n").arg("0");
    }
    for unit in &units {
        cmd.arg("-t").arg(unit);
    }
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = cmd.spawn().context("cannot start journalctl")?;
    let stdout = child.stdout.take().context("journalctl has no stdout")?;
    let mut lines = BufReader::new(stdout).lines();
    tracing::info!(units = ?units, "tailing journald");

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = child.kill().await;
                return Ok(());
            }
            line = lines.next_line() => {
                match line {
                    Ok(Some(line)) => {
                        if let Some(event) = parse_line(&line) {
                            if tx.send(event).await.is_err() {
                                let _ = child.kill().await;
                                return Ok(());
                            }
                        }
                    }
                    Ok(None) => {
                        let _ = child.kill().await;
                        bail!("journalctl stream ended");
                    }
                    Err(err) => {
                        let _ = child.kill().await;
                        return Err(err.into());
                    }
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn run_journald(
    _units: Vec<String>,
    _from_start: bool,
    _tx: mpsc::Sender<AuthEvent>,
    _cancel: CancellationToken,
) -> anyhow::Result<()> {
    bail!("journald source is only supported on Linux")
}

#[allow(dead_code)]
fn _assert_child_send(_: Child) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[tokio::test]
    async fn tails_appended_lines_from_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.log");
        let mut file = std::fs::File::create(&path).unwrap();
        writeln!(
            file,
            "Nov  1 01:02:03 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2"
        )
        .unwrap();
        file.flush().unwrap();

        let cfg = AuthConfig {
            source: AuthSourceKind::File,
            log_paths: vec![path.display().to_string()],
            from_start: true,
            ..Default::default()
        };
        let (tx, mut rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let handle = spawn_auth_source(&cfg, tx, cancel.clone()).unwrap();

        let first = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting for first event")
            .unwrap();
        assert_eq!(first.ip.to_string(), "203.0.113.9");

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(
            file,
            "Nov  1 01:02:04 host sshd[1]: Invalid user admin from 198.51.100.4 port 23 ssh2"
        )
        .unwrap();
        file.flush().unwrap();

        let second = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting for second event")
            .unwrap();
        assert_eq!(second.ip.to_string(), "198.51.100.4");

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[test]
    fn file_source_prefers_existing_path() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("auth.log");
        std::fs::write(&existing, "").unwrap();
        let cfg = AuthConfig {
            source: AuthSourceKind::File,
            log_paths: vec![
                "/nonexistent/auth.log".into(),
                existing.display().to_string(),
            ],
            ..Default::default()
        };
        match resolve(&cfg).unwrap() {
            Resolved::File { path, .. } => assert_eq!(path, existing),
            _ => panic!("expected file source"),
        }
    }
}
