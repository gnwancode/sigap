use std::net::IpAddr;
use std::sync::Arc;

use chrono::{Duration, Utc};
use sigap_act::actions::escalation_duration;
use sigap_act::process::read_start_time;
use sigap_core::config::parse_net;
use sigap_core::{ActionKind, ActionRequest, ActionState, ResponseMode};
use sigap_detect::process::top_by_rss;
use sigap_detect::replay::{simulate, ReplayEvent};
use teloxide::prelude::*;
use teloxide::types::ParseMode;
use teloxide::utils::html::escape;

use crate::format::{clip, format_bans, format_help};
use crate::{sysstat, BotDeps, HandlerResult, VERSION};

pub async fn handle_message(bot: Bot, msg: Message, deps: Arc<BotDeps>) -> HandlerResult {
    let Some(text) = msg.text() else {
        return Ok(());
    };
    let Some((command, args)) = crate::parse_command(text) else {
        return Ok(());
    };

    let chat_id = msg.chat.id.0;
    let user_id = msg.from.as_ref().map(|u| u.id.0);

    if let Some(uid) = user_id {
        if !deps.limiter.allow(uid) {
            reply(
                &bot,
                &msg,
                "⚠️ Terlalu banyak perintah. Tunggu sebentar.".into(),
            )
            .await?;
            return Ok(());
        }
    }

    if command == "id" {
        let uid = user_id
            .map(|u| u.to_string())
            .unwrap_or_else(|| "unknown".into());
        reply(
            &bot,
            &msg,
            format!(
                "user_id: <code>{}</code>\nchat_id: <code>{}</code>",
                uid, chat_id
            ),
        )
        .await?;
        return Ok(());
    }

    let Some(uid) = user_id else {
        return Ok(());
    };
    if !deps.is_authorized(uid, chat_id) {
        tracing::warn!(user_id = uid, chat_id, "perintah ditolak: tidak terdaftar");
        return Ok(());
    }

    match command.as_str() {
        "help" | "start" => reply(&bot, &msg, format_help()).await?,
        "status" => reply(&bot, &msg, status_text(&deps)?).await?,
        "alerts" => reply(&bot, &msg, alerts_text(&deps, &args)?).await?,
        "ban" => reply(&bot, &msg, ban_command(&deps, uid, &args).await?).await?,
        "unban" => reply(&bot, &msg, unban_command(&deps, uid, &args).await?).await?,
        "bans" => reply(&bot, &msg, format_bans(&deps.store.bans()?)).await?,
        "allow" => reply(&bot, &msg, allow_command(&deps, uid, &args).await?).await?,
        "pending" => reply(&bot, &msg, pending_text(&deps)?).await?,
        "mode" => reply(&bot, &msg, mode_command(&deps, &args)?).await?,
        "dryrun" => reply(&bot, &msg, dryrun_command(&deps, &args)?).await?,
        "pause" => reply(&bot, &msg, pause_command(&deps, uid, true).await?).await?,
        "resume" => reply(&bot, &msg, pause_command(&deps, uid, false).await?).await?,
        "audit" => reply(&bot, &msg, audit_text(&deps, &args)?).await?,
        "fw" | "firewall" => reply(&bot, &msg, firewall_text(&deps)).await?,
        "fim" => reply(&bot, &msg, fim_command(&deps, &args).await?).await?,
        "baseline" => reply(&bot, &msg, baseline_command(&deps).await?).await?,
        "canary" => reply(&bot, &msg, canary_command(&deps).await?).await?,
        "procs" => reply(&bot, &msg, procs_text(&deps, &args)?).await?,
        "freeze" => {
            reply(
                &bot,
                &msg,
                process_action(&deps, uid, &args, "freeze").await?,
            )
            .await?
        }
        "thaw" => {
            reply(
                &bot,
                &msg,
                process_action(&deps, uid, &args, "resume").await?,
            )
            .await?
        }
        "kill" => reply(&bot, &msg, process_action(&deps, uid, &args, "kill").await?).await?,
        "vault" => reply(&bot, &msg, vault_text(&deps, &args)?).await?,
        "restore" => reply(&bot, &msg, restore_command(&deps, uid, &args).await?).await?,
        "replay" => reply(&bot, &msg, replay_command(&deps, &args)?).await?,
        "whatif" => reply(&bot, &msg, whatif_command(&deps, &args)?).await?,
        "verify" => reply(&bot, &msg, verify_command(&deps)?).await?,
        "watch" | "scan" => {
            reply(
                &bot,
                &msg,
                "🚧 Fitur ini tersedia pada fase 3 (hardening audit).".into(),
            )
            .await?
        }
        _ => reply(&bot, &msg, "Perintah tidak dikenal. Gunakan /help.".into()).await?,
    }
    Ok(())
}

async fn reply(bot: &Bot, msg: &Message, text: String) -> HandlerResult {
    bot.send_message(msg.chat.id, clip(text))
        .parse_mode(ParseMode::Html)
        .await?;
    Ok(())
}

fn status_text(deps: &BotDeps) -> anyhow::Result<String> {
    let now = Utc::now();
    let uptime = (now - deps.started_at).num_seconds().max(0);
    let days = uptime / 86_400;
    let hours = (uptime % 86_400) / 3_600;
    let minutes = (uptime % 3_600) / 60;
    let uptime_text = if days > 0 {
        format!("{days}d {hours}h {minutes}m")
    } else {
        format!("{hours}h {minutes}m")
    };

    let findings = deps.store.finding_count_since(now - Duration::hours(24))?;
    let pending = deps.store.pending_actions()?.len();
    let bans = deps.store.bans()?.len();
    let whitelist = deps.store.whitelist()?.len();
    let flags = deps.actions.flags();
    let firewall = deps.actions.firewall().backend();

    let load = sysstat::loadavg()
        .map(|(a, b, c)| format!("{a:.2} / {b:.2} / {c:.2}"))
        .unwrap_or_else(|| "n/a".into());
    let mem = match (sysstat::mem_available_mb(), sysstat::mem_total_mb()) {
        (Some(avail), Some(total)) => format!("{avail} MB tersedia / {total} MB"),
        _ => "n/a".into(),
    };

    Ok(format!(
        "🛡️ <b>Sigap v{VERSION}</b>\n\
<b>Uptime:</b> {uptime_text}\n\
<b>Mode:</b> {mode} · <b>Dry-run:</b> {dry}\n\
<b>Dijeda:</b> {paused}\n\
<b>Firewall:</b> <code>{firewall}</code>\n\n\
<b>24 jam terakhir</b>\n\
Temuan: <b>{findings}</b> · Menunggu: <b>{pending}</b>\n\
Blokir aktif: <b>{bans}</b> · Whitelist: <b>{whitelist}</b>\n\n\
<b>Host</b>\n\
Load: <code>{load}</code>\n\
Memori: <code>{mem}</code>",
        mode = flags.mode().as_str(),
        dry = if flags.dry_run() { "ON 🧪" } else { "OFF" },
        paused = if flags.paused() { "ya ⏸️" } else { "tidak" },
    ))
}

fn alerts_text(deps: &BotDeps, args: &[String]) -> anyhow::Result<String> {
    let limit = args
        .first()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(5)
        .clamp(1, 20);
    let findings = deps.store.recent_findings(limit)?;
    if findings.is_empty() {
        return Ok("Belum ada temuan.".into());
    }
    let mut text = format!("<b>🔔 {} temuan terbaru</b>\n\n", findings.len());
    for f in findings {
        text.push_str(&format!(
            "{} <b>{}</b>\n<code>{}</code> · {} · conf {}%\n<i>{}</i>\n\n",
            f.severity.badge(),
            escape(&f.title),
            escape(&f.subject.label()),
            escape(&f.detector),
            f.confidence,
            f.created_at.format("%Y-%m-%d %H:%M UTC")
        ));
    }
    Ok(text)
}

async fn ban_command(deps: &BotDeps, uid: u64, args: &[String]) -> anyhow::Result<String> {
    let Some(raw_ip) = args.first() else {
        return Ok("Format: <code>/ban &lt;ip&gt; [detik]</code>".into());
    };
    let ip: IpAddr = match raw_ip.parse() {
        Ok(ip) => ip,
        Err(_) => {
            return Ok(format!(
                "❌ Alamat tidak valid: <code>{}</code>",
                escape(raw_ip)
            ))
        }
    };
    let prior = deps.store.ban_count(ip)?;
    let duration = match args.get(1) {
        Some(raw) => match raw.parse::<u64>() {
            Ok(secs) if secs > 0 && secs <= 30 * 24 * 3600 => secs,
            _ => return Ok("❌ Durasi harus 1..2592000 detik.".into()),
        },
        None => escalation_duration(&deps.cfg.auth.escalation_secs, prior).unwrap_or(3600),
    };

    let kind = ActionKind::BanIp {
        ip,
        duration_secs: Some(duration),
        reason: format!("manual dari telegram:{uid}"),
    };
    if let Err(err) = deps.actions.guard(&kind) {
        return Ok(format!("⛔ {}", escape(&err.to_string())));
    }
    let mut action = manual_action(deps, kind, uid);
    match deps.actions.execute(&mut action).await {
        Ok(()) => Ok(format!(
            "{} <b>{}</b>\n{}",
            state_icon(action.state),
            escape(&action.kind.label()),
            escape(action.result.as_deref().unwrap_or("selesai"))
        )),
        Err(err) => Ok(format!("❌ Gagal: {}", escape(&err.to_string()))),
    }
}

async fn unban_command(deps: &BotDeps, uid: u64, args: &[String]) -> anyhow::Result<String> {
    let Some(raw_ip) = args.first() else {
        return Ok("Format: <code>/unban &lt;ip&gt;</code>".into());
    };
    let ip: IpAddr = match raw_ip.parse() {
        Ok(ip) => ip,
        Err(_) => {
            return Ok(format!(
                "❌ Alamat tidak valid: <code>{}</code>",
                escape(raw_ip)
            ))
        }
    };
    let mut action = manual_action(deps, ActionKind::UnbanIp { ip }, uid);
    match deps.actions.execute(&mut action).await {
        Ok(()) => Ok(format!(
            "{} <b>{}</b>",
            state_icon(action.state),
            escape(&action.kind.label())
        )),
        Err(err) => Ok(format!("❌ Gagal: {}", escape(&err.to_string()))),
    }
}

async fn allow_command(deps: &BotDeps, uid: u64, args: &[String]) -> anyhow::Result<String> {
    let Some(raw) = args.first() else {
        return Ok("Format: <code>/allow &lt;ip|cidr&gt; [catatan]</code>".into());
    };
    let net = match parse_net(raw) {
        Ok(net) => net,
        Err(err) => return Ok(format!("❌ CIDR tidak valid: {}", escape(&err))),
    };
    let note = if args.len() > 1 {
        args[1..].join(" ")
    } else {
        "manual".into()
    };
    let mut action = manual_action(deps, ActionKind::WhitelistIp { net, note }, uid);
    match deps.actions.execute(&mut action).await {
        Ok(()) => Ok(format!(
            "{} <b>{}</b>\n{}",
            state_icon(action.state),
            escape(&action.kind.label()),
            escape(action.result.as_deref().unwrap_or("selesai"))
        )),
        Err(err) => Ok(format!("❌ Gagal: {}", escape(&err.to_string()))),
    }
}

fn pending_text(deps: &BotDeps) -> anyhow::Result<String> {
    let pending = deps.store.pending_actions()?;
    if pending.is_empty() {
        return Ok("Tidak ada aksi yang menunggu persetujuan.".into());
    }
    let mut text = format!("<b>⏳ {} aksi menunggu</b>\n\n", pending.len());
    for action in pending.iter().take(20) {
        text.push_str(&format!(
            "<code>{}</code> — {}\n<i>berlaku hingga {}</i>\n\n",
            action.short_id,
            escape(&action.kind.label()),
            action.expires_at.format("%Y-%m-%d %H:%M UTC")
        ));
    }
    Ok(text)
}

fn mode_command(deps: &BotDeps, args: &[String]) -> anyhow::Result<String> {
    let flags = deps.actions.flags();
    match args.first() {
        None => Ok(format!(
            "Mode saat ini: <b>{}</b>\nPilihan: alert_only, confirm, tiered, auto",
            flags.mode().as_str()
        )),
        Some(raw) => match ResponseMode::parse(raw) {
            Some(mode) => {
                flags.set_mode(mode);
                deps.store.setting_set("mode", mode.as_str())?;
                Ok(format!("✅ Mode diubah menjadi <b>{}</b>.", mode.as_str()))
            }
            None => Ok("❌ Mode tidak dikenal. Pilihan: alert_only, confirm, tiered, auto.".into()),
        },
    }
}

fn dryrun_command(deps: &BotDeps, args: &[String]) -> anyhow::Result<String> {
    let flags = deps.actions.flags();
    match args.first().map(|s| s.to_ascii_lowercase()) {
        None => Ok(format!(
            "Dry-run: <b>{}</b>",
            if flags.dry_run() { "ON 🧪" } else { "OFF" }
        )),
        Some(value) => match value.as_str() {
            "on" | "true" | "1" | "ya" => {
                flags.set_dry_run(true);
                deps.store.setting_set("dry_run", "true")?;
                Ok("✅ Dry-run <b>ON</b>: aksi hanya disimulasikan.".into())
            }
            "off" | "false" | "0" | "tidak" => {
                flags.set_dry_run(false);
                deps.store.setting_set("dry_run", "false")?;
                Ok("✅ Dry-run <b>OFF</b>: aksi akan benar-benar dijalankan.".into())
            }
            _ => Ok("Format: <code>/dryrun on|off</code>".into()),
        },
    }
}

async fn pause_command(deps: &BotDeps, uid: u64, pause: bool) -> anyhow::Result<String> {
    let kind = if pause {
        ActionKind::Pause
    } else {
        ActionKind::Resume
    };
    let mut action = manual_action(deps, kind, uid);
    match deps.actions.execute(&mut action).await {
        Ok(()) => {
            deps.store
                .setting_set("paused", if pause { "true" } else { "false" })?;
            Ok(format!(
                "{} {}",
                state_icon(action.state),
                if pause {
                    "Aksi destruktif dijeda."
                } else {
                    "Aksi dilanjutkan."
                }
            ))
        }
        Err(err) => Ok(format!("❌ Gagal: {}", escape(&err.to_string()))),
    }
}

fn audit_text(deps: &BotDeps, args: &[String]) -> anyhow::Result<String> {
    let limit = args
        .first()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(10)
        .clamp(1, 50);
    let entries = deps.store.recent_audit(limit)?;
    if entries.is_empty() {
        return Ok("Audit trail kosong.".into());
    }
    let mut text = format!("<b>📜 {} entri audit terbaru</b>\n\n", entries.len());
    for entry in entries {
        text.push_str(&format!(
            "<code>{}</code> · <b>{}</b>\n{} → {} ({})\n\n",
            entry.ts.format("%m-%d %H:%M:%S"),
            escape(&entry.action),
            escape(&entry.target),
            escape(&entry.outcome),
            escape(&entry.actor)
        ));
    }
    Ok(text)
}

fn firewall_text(deps: &BotDeps) -> String {
    let flags = deps.actions.flags();
    format!(
        "<b>Firewall</b>\nBackend: <code>{}</code>\nDry-run: <b>{}</b>\nMode: <b>{}</b>\nDijeda: <b>{}</b>",
        escape(&deps.actions.firewall().backend()),
        if flags.dry_run() { "ON 🧪" } else { "OFF" },
        flags.mode().as_str(),
        if flags.paused() { "ya" } else { "tidak" }
    )
}

async fn fim_command(deps: &BotDeps, args: &[String]) -> anyhow::Result<String> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    if sub == "rescan" {
        let Some(fim) = &deps.fim else {
            return Ok("FIM controller tidak aktif.".into());
        };
        return Ok(if fim.rescan().await {
            "🔄 Rescan FIM dijadwalkan; hasil akan dikirim sebagai alert.".into()
        } else {
            "❌ Gagal mengirim perintah rescan.".into()
        });
    }

    let baseline = deps.store.baseline_all()?.len();
    let canaries = deps.store.canary_list()?.len();
    let vault = deps
        .vault
        .as_ref()
        .and_then(|vault| vault.list().ok())
        .map(|records| records.len())
        .unwrap_or(0);
    Ok(format!(
        "<b>FIM</b>\nEnabled: {}\nRoots: {}\nBaseline: {} file\nCanary: {}\nVault: {} objek\nController: {}",
        if deps.cfg.fim.enabled { "ya" } else { "tidak" },
        deps.cfg.fim.roots.len(),
        baseline,
        canaries,
        vault,
        if deps.fim.is_some() { "siap" } else { "tidak" }
    ))
}

async fn baseline_command(deps: &BotDeps) -> anyhow::Result<String> {
    let Some(fim) = &deps.fim else {
        return Ok("FIM controller tidak aktif.".into());
    };
    Ok(if fim.capture_baseline().await {
        "📸 Baseline FIM dijadwalkan. Konfirmasi akan dikirim setelah selesai.".into()
    } else {
        "❌ Gagal mengirim perintah baseline.".into()
    })
}

async fn canary_command(deps: &BotDeps) -> anyhow::Result<String> {
    let Some(fim) = &deps.fim else {
        return Ok("FIM controller tidak aktif.".into());
    };
    Ok(if fim.deploy_canaries().await {
        "🪤 Pembuatan canary dijadwalkan.".into()
    } else {
        "❌ Gagal mengirim perintah canary.".into()
    })
}

fn procs_text(deps: &BotDeps, args: &[String]) -> anyhow::Result<String> {
    let _ = deps;
    let limit = args
        .first()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(10)
        .clamp(1, 30);
    let procs = top_by_rss(limit);
    if procs.is_empty() {
        return Ok("Data proses tidak tersedia di platform ini.".into());
    }
    let mut text = format!("<b>🧠 {} proses teratas (RSS)</b>\n\n", procs.len());
    for process in procs {
        let exe = std::path::Path::new(&process.exe)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&process.exe);
        text.push_str(&format!(
            "<code>{}</code> <b>{}</b> · {} MB\n<i>{}</i>\n",
            process.pid,
            escape(&process.comm),
            process.rss_kb / 1024,
            escape(exe)
        ));
    }
    text.push_str("\nGunakan /freeze &lt;pid&gt;, /thaw &lt;pid&gt;, atau /kill &lt;pid&gt;.");
    Ok(clip(text))
}

async fn process_action(
    deps: &BotDeps,
    uid: u64,
    args: &[String],
    verb: &str,
) -> anyhow::Result<String> {
    let Some(pid) = args.first().and_then(|value| value.parse::<u32>().ok()) else {
        return Ok(format!("Format: <code>/{verb} &lt;pid&gt;</code>"));
    };
    let Some(start_time) = read_start_time(pid) else {
        return Ok(format!("❌ PID {pid} tidak ditemukan."));
    };
    let kind = match verb {
        "freeze" => ActionKind::FreezeProcess {
            pid,
            start_time: Some(start_time),
        },
        "resume" => ActionKind::ResumeProcess {
            pid,
            start_time: Some(start_time),
        },
        _ => ActionKind::KillProcess {
            pid,
            start_time: Some(start_time),
        },
    };
    if let Err(err) = deps.actions.guard(&kind) {
        return Ok(format!("⛔ {}", escape(&err.to_string())));
    }
    let mut action = manual_action(deps, kind, uid);
    match deps.actions.execute(&mut action).await {
        Ok(()) => Ok(format!(
            "{} <b>{}</b>\n{}",
            state_icon(action.state),
            escape(&action.kind.label()),
            escape(action.result.as_deref().unwrap_or("selesai"))
        )),
        Err(err) => Ok(format!("❌ Gagal: {}", escape(&err.to_string()))),
    }
}

fn vault_text(deps: &BotDeps, args: &[String]) -> anyhow::Result<String> {
    let Some(vault) = &deps.vault else {
        return Ok("Vault tidak dikonfigurasi.".into());
    };
    let limit = args
        .first()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(10)
        .clamp(1, 30);
    let records = vault.list()?;
    if records.is_empty() {
        return Ok("Vault kosong.".into());
    }
    let mut text = format!("<b>🗄️ {} objek vault</b>\n\n", records.len());
    for record in records.iter().take(limit) {
        text.push_str(&format!(
            "<code>{}</code> · {}\n<i>{}</i> · {}\n\n",
            short_hash(&record.sha256),
            escape(&record.kind),
            escape(&record.origin_path),
            record.created_at.format("%Y-%m-%d %H:%M UTC")
        ));
    }
    text.push_str("Pulihkan: <code>/restore &lt;path&gt; [sha]</code>");
    Ok(clip(text))
}

async fn restore_command(deps: &BotDeps, uid: u64, args: &[String]) -> anyhow::Result<String> {
    let Some(path) = args.first() else {
        return Ok("Format: <code>/restore &lt;path&gt; [sha]</code>".into());
    };
    let kind = ActionKind::RestoreFile {
        path: path.clone(),
        sha256: args.get(1).cloned(),
    };
    if let Err(err) = deps.actions.guard(&kind) {
        return Ok(format!("⛔ {}", escape(&err.to_string())));
    }
    let mut action = manual_action(deps, kind, uid);
    match deps.actions.execute(&mut action).await {
        Ok(()) => Ok(format!(
            "{} <b>{}</b>\n{}",
            state_icon(action.state),
            escape(&action.kind.label()),
            escape(action.result.as_deref().unwrap_or("selesai"))
        )),
        Err(err) => Ok(format!("❌ Gagal: {}", escape(&err.to_string()))),
    }
}

fn replay_command(deps: &BotDeps, args: &[String]) -> anyhow::Result<String> {
    let days = args
        .first()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(7)
        .clamp(1, 30);
    let threshold = args
        .get(1)
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(deps.cfg.auth.max_failures)
        .max(1);
    let window = args
        .get(2)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(deps.cfg.auth.window_secs)
        .clamp(1, 86_400);
    run_replay(deps, days, threshold, window)
}

fn whatif_command(deps: &BotDeps, args: &[String]) -> anyhow::Result<String> {
    let mut days = 7u64;
    let mut threshold = deps.cfg.auth.max_failures.max(1);
    let mut window = deps.cfg.auth.window_secs.max(1);
    for arg in args {
        let Some((key, value)) = arg.split_once('=') else {
            continue;
        };
        match key {
            "days" => days = value.parse().unwrap_or(days).clamp(1, 30),
            "max_failures" | "threshold" => threshold = value.parse().unwrap_or(threshold).max(1),
            "window" => window = value.parse().unwrap_or(window).clamp(1, 86_400),
            _ => {}
        }
    }
    run_replay(deps, days, threshold, window)
}

fn run_replay(deps: &BotDeps, days: u64, threshold: u32, window: u64) -> anyhow::Result<String> {
    let since = Utc::now() - Duration::days(days as i64);
    let stored = deps.store.auth_events_since(since, 200_000)?;
    if stored.is_empty() {
        return Ok(
            "Belum ada auth event tersimpan. Replay membutuhkan data dari detektor auth.".into(),
        );
    }
    let events: Vec<ReplayEvent> = stored
        .into_iter()
        .map(|event| ReplayEvent {
            ts: event.ts,
            ip: event.ip,
            outcome: event.outcome,
        })
        .collect();
    let stats = simulate(&events, window, threshold, |ip| {
        deps.actions.guard_ip(ip).is_err()
    });

    let mut text = format!(
        "<b>🧪 Replay {} hari</b>\nthreshold={} window={}s\n\n\
Events: <b>{}</b> (gagal {}, sukses {})\nUnique IP: <b>{}</b>\n\
Findings: <b>{}</b> · Akan ban: <b>{}</b> · Dilindungi: <b>{}</b>\n\n<b>Kandidat</b>\n",
        days,
        threshold,
        window,
        stats.events,
        stats.failures,
        stats.accepted,
        stats.unique_ips,
        stats.findings,
        stats.would_ban,
        stats.protected
    );
    for candidate in stats.candidates.iter().take(8) {
        let status = if candidate.would_ban { "DIBAN" } else { "aman" };
        let protected = if candidate.protected {
            " [dilindungi]"
        } else {
            ""
        };
        text.push_str(&format!(
            "<code>{}</code> — {} gagal — {}{}\n",
            candidate.ip, candidate.failures, status, protected
        ));
    }
    Ok(clip(text))
}

fn verify_command(deps: &BotDeps) -> anyhow::Result<String> {
    let report = deps.store.verify_audit_chain(Some(200_000))?;
    let stored = deps.store.audit_head()?;
    let status = if report.ok { "utuh" } else { "RUSAK" };
    let mut text = format!(
        "<b>🔐 Audit chain: {}</b>\nDiverifikasi: {} entri\nHead tersimpan: <code>{}</code> ({} entri)\nHead dihitung: <code>{}</code>",
        status,
        report.entries,
        short_hash(&stored.head),
        stored.count,
        short_hash(&report.head)
    );
    if let Some(first_bad) = &report.first_bad {
        text.push_str(&format!(
            "\n⚠️ Entri pertama tidak cocok: <code>{first_bad}</code>"
        ));
    }
    if report.truncated {
        text.push_str("\n<i>Verifikasi dibatasi 200.000 entri.</i>");
    }
    Ok(text)
}

fn short_hash(hash: &str) -> String {
    hash.chars().take(16).collect()
}

fn manual_action(deps: &BotDeps, kind: ActionKind, uid: u64) -> ActionRequest {
    ActionRequest::new(
        kind,
        None,
        format!("telegram:{uid}"),
        Duration::seconds(deps.cfg.responder.approval_ttl_secs as i64),
        false,
        deps.actions.is_dry_run(),
        Utc::now(),
    )
}

fn state_icon(state: ActionState) -> &'static str {
    match state {
        ActionState::Executed => "✅",
        ActionState::Simulated => "🧪",
        ActionState::Failed => "❌",
        ActionState::Rejected => "🚫",
        _ => "ℹ️",
    }
}
