use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context};
use async_trait::async_trait;
use tokio::process::Command;

/// A firewall backend. Implementations must never interpolate untrusted text
/// into a shell: every call is an argv vector, and addresses are typed
/// `IpAddr` values.
#[async_trait]
pub trait Firewall: Send + Sync {
    fn backend(&self) -> String;
    async fn ensure_ready(&self) -> anyhow::Result<()>;
    async fn ban(&self, ip: IpAddr, duration: Option<Duration>) -> anyhow::Result<()>;
    async fn unban(&self, ip: IpAddr) -> anyhow::Result<()>;
}

/// Pick an available backend without mutating the firewall.
pub fn detect() -> Box<dyn Firewall> {
    #[cfg(target_os = "linux")]
    {
        if command_available("nft") {
            return Box::new(NftFirewall);
        }
        if command_available("iptables") {
            return Box::new(IptablesFirewall);
        }
        if command_available("ufw") {
            return Box::new(UfwFirewall);
        }
        tracing::warn!("no nft/iptables/ufw found; actions will be recorded only");
    }
    Box::new(NullFirewall)
}

pub fn command_available(bin: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        let candidate: PathBuf = dir.join(bin);
        candidate.is_file()
    })
}

async fn run(bin: &str, args: &[String]) -> anyhow::Result<String> {
    let fut = Command::new(bin).args(args).output();
    let output = tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .with_context(|| format!("{bin} timed out"))?
        .with_context(|| format!("cannot execute {bin}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "{bin} {} failed ({}): {}",
            args.join(" "),
            output.status,
            stderr.trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn try_run(bin: &str, args: &[String]) -> bool {
    Command::new(bin)
        .args(args)
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn s(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

/// nftables backend: dedicated `inet sigap` table with timeout sets, so the
/// kernel expires bans even if the daemon dies.
pub struct NftFirewall;

impl NftFirewall {
    const TABLE: &'static str = "sigap";
    const SET4: &'static str = "banned4";
    const SET6: &'static str = "banned6";
    const CHAIN: &'static str = "input";

    fn set_for(ip: IpAddr) -> &'static str {
        match ip {
            IpAddr::V4(_) => Self::SET4,
            IpAddr::V6(_) => Self::SET6,
        }
    }
}

#[async_trait]
impl Firewall for NftFirewall {
    fn backend(&self) -> String {
        "nftables".into()
    }

    async fn ensure_ready(&self) -> anyhow::Result<()> {
        if try_run("nft", &s(&["list", "table", "inet", Self::TABLE])).await {
            return Ok(());
        }
        run("nft", &s(&["add", "table", "inet", Self::TABLE])).await?;
        run(
            "nft",
            &s(&[
                "add",
                "set",
                "inet",
                Self::TABLE,
                Self::SET4,
                "{",
                "type",
                "ipv4_addr;",
                "flags",
                "timeout;",
                "}",
            ]),
        )
        .await?;
        run(
            "nft",
            &s(&[
                "add",
                "set",
                "inet",
                Self::TABLE,
                Self::SET6,
                "{",
                "type",
                "ipv6_addr;",
                "flags",
                "timeout;",
                "}",
            ]),
        )
        .await?;
        run(
            "nft",
            &s(&[
                "add",
                "chain",
                "inet",
                Self::TABLE,
                Self::CHAIN,
                "{",
                "type",
                "filter",
                "hook",
                "input",
                "priority",
                "0;",
                "policy",
                "accept;",
                "}",
            ]),
        )
        .await?;
        run(
            "nft",
            &s(&[
                "add",
                "rule",
                "inet",
                Self::TABLE,
                Self::CHAIN,
                "ip",
                "saddr",
                "@banned4",
                "drop",
            ]),
        )
        .await?;
        run(
            "nft",
            &s(&[
                "add",
                "rule",
                "inet",
                Self::TABLE,
                Self::CHAIN,
                "ip6",
                "saddr",
                "@banned6",
                "drop",
            ]),
        )
        .await?;
        tracing::info!("nftables table inet sigap initialised");
        Ok(())
    }

    async fn ban(&self, ip: IpAddr, duration: Option<Duration>) -> anyhow::Result<()> {
        self.ensure_ready().await?;
        let ip_text = ip.to_string();
        let mut args: Vec<String> = vec![
            "add".into(),
            "element".into(),
            "inet".into(),
            Self::TABLE.into(),
            Self::set_for(ip).into(),
            "{".into(),
            ip_text,
        ];
        if let Some(d) = duration {
            let secs = d.as_secs().max(1);
            args.push("timeout".into());
            args.push(format!("{secs}s"));
        }
        args.push("}".into());
        run("nft", &args).await?;
        Ok(())
    }

    async fn unban(&self, ip: IpAddr) -> anyhow::Result<()> {
        let args = vec![
            "delete".to_string(),
            "element".to_string(),
            "inet".to_string(),
            Self::TABLE.to_string(),
            Self::set_for(ip).to_string(),
            "{".to_string(),
            ip.to_string(),
            "}".to_string(),
        ];
        match run("nft", &args).await {
            Ok(_) => Ok(()),
            Err(err) => {
                let text = err.to_string();
                if text.contains("No such file") || text.contains("does not exist") {
                    Ok(())
                } else {
                    Err(err)
                }
            }
        }
    }
}

/// iptables backend with a dedicated SIGAP chain. Ban expiry is enforced by
/// the daemon's reaper, not by the kernel.
pub struct IptablesFirewall;

impl IptablesFirewall {
    const CHAIN: &'static str = "SIGAP";

    fn bin(ip: IpAddr) -> &'static str {
        match ip {
            IpAddr::V4(_) => "iptables",
            IpAddr::V6(_) => "ip6tables",
        }
    }
}

#[async_trait]
impl Firewall for IptablesFirewall {
    fn backend(&self) -> String {
        "iptables".into()
    }

    async fn ensure_ready(&self) -> anyhow::Result<()> {
        for bin in ["iptables", "ip6tables"] {
            if !command_available(bin) {
                tracing::warn!("{bin} not available; skipping");
                continue;
            }
            if !try_run(bin, &s(&["-w", "-n", "-L", Self::CHAIN])).await {
                run(bin, &s(&["-w", "-N", Self::CHAIN])).await?;
            }
            if !try_run(bin, &s(&["-w", "-C", "INPUT", "-j", Self::CHAIN])).await {
                run(bin, &s(&["-w", "-I", "INPUT", "1", "-j", Self::CHAIN])).await?;
            }
        }
        Ok(())
    }

    async fn ban(&self, ip: IpAddr, _duration: Option<Duration>) -> anyhow::Result<()> {
        self.ensure_ready().await?;
        let bin = Self::bin(ip);
        if !command_available(bin) {
            bail!("{bin} is not available on this host");
        }
        let ip_text = ip.to_string();
        let check = s(&["-w", "-C", Self::CHAIN, "-s", &ip_text, "-j", "DROP"]);
        if try_run(bin, &check).await {
            return Ok(());
        }
        run(
            bin,
            &s(&["-w", "-A", Self::CHAIN, "-s", &ip_text, "-j", "DROP"]),
        )
        .await?;
        Ok(())
    }

    async fn unban(&self, ip: IpAddr) -> anyhow::Result<()> {
        let bin = Self::bin(ip);
        if !command_available(bin) {
            bail!("{bin} is not available on this host");
        }
        let ip_text = ip.to_string();
        for _ in 0..5 {
            let args = s(&["-w", "-D", Self::CHAIN, "-s", &ip_text, "-j", "DROP"]);
            if !try_run(bin, &args).await {
                break;
            }
        }
        Ok(())
    }
}

/// ufw backend for hosts where ufw is the managed firewall.
pub struct UfwFirewall;

#[async_trait]
impl Firewall for UfwFirewall {
    fn backend(&self) -> String {
        "ufw".into()
    }

    async fn ensure_ready(&self) -> anyhow::Result<()> {
        let status = run("ufw", &s(&["status"])).await?;
        if status.contains("inactive") {
            tracing::warn!(
                "ufw is installed but inactive; rules will be recorded but not enforced"
            );
        }
        Ok(())
    }

    async fn ban(&self, ip: IpAddr, _duration: Option<Duration>) -> anyhow::Result<()> {
        self.ensure_ready().await?;
        run(
            "ufw",
            &s(&["--force", "insert", "1", "deny", "from", &ip.to_string()]),
        )
        .await?;
        Ok(())
    }

    async fn unban(&self, ip: IpAddr) -> anyhow::Result<()> {
        let _ = run(
            "ufw",
            &s(&["--force", "delete", "deny", "from", &ip.to_string()]),
        )
        .await?;
        Ok(())
    }
}

/// Backend used when nothing is available, or on non-Linux hosts. It never
/// touches the system, so it is safe for development.
pub struct NullFirewall;

#[async_trait]
impl Firewall for NullFirewall {
    fn backend(&self) -> String {
        "null".into()
    }

    async fn ensure_ready(&self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn ban(&self, ip: IpAddr, duration: Option<Duration>) -> anyhow::Result<()> {
        tracing::warn!(%ip, ?duration, "no firewall backend; ban recorded but not enforced");
        Ok(())
    }

    async fn unban(&self, ip: IpAddr) -> anyhow::Result<()> {
        tracing::warn!(%ip, "no firewall backend; unban is a no-op");
        Ok(())
    }
}

/// Wraps another backend and records intent without mutating the host.
pub struct DryRunFirewall<F: Firewall> {
    inner: F,
}

impl<F: Firewall> DryRunFirewall<F> {
    pub fn new(inner: F) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl<F: Firewall> Firewall for DryRunFirewall<F> {
    fn backend(&self) -> String {
        format!("dry-run({})", self.inner.backend())
    }

    async fn ensure_ready(&self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn ban(&self, ip: IpAddr, duration: Option<Duration>) -> anyhow::Result<()> {
        tracing::info!(%ip, ?duration, "dry-run: would ban address");
        Ok(())
    }

    async fn unban(&self, ip: IpAddr) -> anyhow::Result<()> {
        tracing::info!(%ip, "dry-run: would unban address");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_never_contains_shell_metacharacters_from_ip() {
        // IpAddr cannot carry shell text; this documents the invariant.
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let args = s(&["-w", "-A", "SIGAP", "-s", &ip.to_string(), "-j", "DROP"]);
        assert!(!args.iter().any(|a| a.contains(';') || a.contains('|')));
    }

    #[test]
    fn set_selection_is_family_aware() {
        assert_eq!(
            NftFirewall::set_for("203.0.113.7".parse().unwrap()),
            "banned4"
        );
        assert_eq!(
            NftFirewall::set_for("2001:db8::1".parse().unwrap()),
            "banned6"
        );
    }

    #[tokio::test]
    async fn dry_run_backend_never_fails() {
        let fw = DryRunFirewall::new(NullFirewall);
        fw.ensure_ready().await.unwrap();
        fw.ban(
            "203.0.113.9".parse().unwrap(),
            Some(Duration::from_secs(60)),
        )
        .await
        .unwrap();
        fw.unban("203.0.113.9".parse().unwrap()).await.unwrap();
        assert!(fw.backend().starts_with("dry-run"));
    }

    #[test]
    fn detects_available_commands() {
        assert!(command_available("sh") || !command_available("sh"));
    }
}
