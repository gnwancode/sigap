use std::time::Duration;

use chrono::Utc;
use sigap_core::{ActionKind, Finding, Severity, Subject};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Start banner-only decoy listeners. Any connection is high-confidence
/// scanning and is proposed for a one-hour block.
pub fn spawn_ports(
    ports: Vec<u16>,
    findings: mpsc::Sender<Finding>,
    cancel: CancellationToken,
) -> Vec<JoinHandle<()>> {
    ports
        .into_iter()
        .map(|port| {
            let findings = findings.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let listener = match TcpListener::bind(("0.0.0.0", port)).await {
                    Ok(listener) => listener,
                    Err(err) => {
                        tracing::warn!(port, error = %err, "trap port cannot bind");
                        return;
                    }
                };
                tracing::info!(port, "decoy trap port listening");
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((socket, addr)) => {
                                    let ip = addr.ip();
                                    tracing::warn!(%ip, port, "connection to decoy port");
                                    let finding = Finding::new(
                                        "trap",
                                        Severity::High,
                                        92,
                                        "Koneksi ke port umpan",
                                        format!("{ip} menghubungi port umpan {port}."),
                                        Subject::Ip(ip),
                                        serde_json::json!({"ip": ip.to_string(), "port": port, "source": "trap"}),
                                        format!("trap:{ip}:{port}"),
                                        Utc::now(),
                                    )
                                    .with_action(ActionKind::BanIp {
                                        ip,
                                        duration_secs: Some(3600),
                                        reason: format!("trap port {port}"),
                                    });
                                    let _ = findings.send(finding).await;
                                    let _ = socket.try_write(b"SIGAP decoy\r\n");
                                    tokio::time::sleep(Duration::from_secs(1)).await;
                                }
                                Err(err) => {
                                    tracing::warn!(port, error = %err, "trap accept failed");
                                }
                            }
                        }
                    }
                }
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn reports_connection_to_decoy() {
        // Pick a free high port first.
        let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let (tx, mut rx) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        let handles = spawn_ports(vec![port], tx, cancel.clone());
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let _ = client.write_all(b"probe").await;

        let finding = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timed out")
            .expect("no finding");
        assert_eq!(finding.detector, "trap");
        assert_eq!(finding.subject.label(), "127.0.0.1");

        cancel.cancel();
        for handle in handles {
            let _ = handle.await;
        }
    }
}
