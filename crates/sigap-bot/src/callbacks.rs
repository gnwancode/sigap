use std::sync::Arc;

use chrono::Utc;
use ipnet::IpNet;
use sigap_core::{ActionKind, ActionRequest, ActionState};
use sigap_store::AuditEntry;
use teloxide::prelude::*;
use teloxide::types::ParseMode;
use teloxide::utils::html::escape;

use crate::{BotDeps, HandlerResult};

pub async fn handle_callback(bot: Bot, q: CallbackQuery, deps: Arc<BotDeps>) -> HandlerResult {
    let Some(data) = q.data.clone() else {
        return Ok(());
    };
    let uid = q.from.id.0;
    let chat_id = q.regular_message().map(|m| m.chat.id.0);
    let authorized = deps.cfg.telegram.allowed_user_ids.contains(&uid)
        && chat_id.is_some_and(|c| deps.cfg.telegram.allowed_chat_ids.contains(&c));
    if !authorized {
        tracing::warn!(user_id = uid, "callback ditolak: tidak terdaftar");
        answer(&bot, &q, "Tidak diizinkan.").await;
        return Ok(());
    }
    if data.len() < 2 {
        answer(&bot, &q, "Data tombol tidak valid.").await;
        return Ok(());
    }
    let (verb, token_raw) = data.split_at(1);
    let verb = verb.to_string();
    if !matches!(verb.as_str(), "a" | "r" | "w") {
        answer(&bot, &q, "Tombol tidak dikenal.").await;
        return Ok(());
    }

    let now = Utc::now().timestamp().clamp(0, u32::MAX as i64) as u32;
    let token = match deps.approvals.verify(token_raw, now) {
        Ok(token) => token,
        Err(err) => {
            answer(&bot, &q, &format!("Token tidak berlaku: {err}")).await;
            edit_original(
                &bot,
                &q,
                "⌛ <b>Kedaluwarsa</b>\nToken persetujuan sudah tidak berlaku.",
            )
            .await;
            return Ok(());
        }
    };

    let mut action =
        match deps
            .store
            .consume_approval(&token.short_id, &token.nonce_hex(), Utc::now())
        {
            Ok(action) => action,
            Err(err) => {
                answer(&bot, &q, &format!("Tidak dapat diproses: {err}")).await;
                edit_original(
                    &bot,
                    &q,
                    &format!(
                        "⚠️ <b>Tidak dapat diproses</b>\n{}",
                        escape(&err.to_string())
                    ),
                )
                .await;
                return Ok(());
            }
        };

    match verb.as_str() {
        "a" => {
            let outcome = deps.actions.execute(&mut action).await;
            let text = match &outcome {
                Ok(()) => format!(
                    "{} <b>{}</b>\n{}",
                    icon(action.state),
                    escape(&action.kind.label()),
                    escape(action.result.as_deref().unwrap_or("selesai"))
                ),
                Err(err) => format!(
                    "❌ <b>Gagal menjalankan aksi</b>\n{}",
                    escape(&err.to_string())
                ),
            };
            answer(
                &bot,
                &q,
                if outcome.is_ok() {
                    "Aksi dijalankan."
                } else {
                    "Aksi gagal."
                },
            )
            .await;
            edit_original(&bot, &q, &text).await;
        }
        "r" => {
            deps.store.set_action_state(
                &mut action,
                ActionState::Rejected,
                Some(format!("ditolak oleh telegram:{uid}")),
            )?;
            append_rejection_audit(&deps, &action)?;
            answer(&bot, &q, "Ditolak.").await;
            edit_original(
                &bot,
                &q,
                &format!(
                    "🚫 <b>{}</b>\nDitolak oleh <code>{}</code>.",
                    escape(&action.kind.label()),
                    uid
                ),
            )
            .await;
        }
        "w" => {
            let Some(ip) = action.kind.target_ip() else {
                answer(&bot, &q, "Aksi ini tidak memiliki IP.").await;
                return Ok(());
            };
            let net = match IpNet::new(ip, if ip.is_ipv4() { 32 } else { 128 }) {
                Ok(net) => net,
                Err(err) => {
                    answer(&bot, &q, &format!("CIDR tidak valid: {err}")).await;
                    return Ok(());
                }
            };
            let mut whitelist = ActionRequest::new(
                ActionKind::WhitelistIp {
                    net,
                    note: format!("whitelist dari alert {}", action.short_id),
                },
                Some(action.id),
                format!("telegram:{uid}"),
                chrono::Duration::seconds(60),
                false,
                deps.actions.is_dry_run(),
                Utc::now(),
            );
            let outcome = deps.actions.execute(&mut whitelist).await;
            match outcome {
                Ok(()) => {
                    deps.store.set_action_state(
                        &mut action,
                        ActionState::Rejected,
                        Some("di-whitelist".into()),
                    )?;
                    append_rejection_audit(&deps, &action)?;
                    answer(&bot, &q, "IP di-whitelist.").await;
                    edit_original(
                        &bot,
                        &q,
                        &format!(
                            "📌 <b>{}</b>\nIP <code>{}</code> di-whitelist; blokir dibatalkan.",
                            escape(&action.kind.label()),
                            ip
                        ),
                    )
                    .await;
                }
                Err(err) => {
                    answer(&bot, &q, "Gagal menambahkan whitelist.").await;
                    edit_original(
                        &bot,
                        &q,
                        &format!("❌ <b>Gagal</b>\n{}", escape(&err.to_string())),
                    )
                    .await;
                }
            }
        }
        _ => {
            answer(&bot, &q, "Tombol tidak dikenal.").await;
        }
    }
    Ok(())
}

async fn answer(bot: &Bot, q: &CallbackQuery, text: &str) {
    let clipped: String = text.chars().take(190).collect();
    let _ = bot.answer_callback_query(q.id.clone()).text(clipped).await;
}

async fn edit_original(bot: &Bot, q: &CallbackQuery, text: &str) {
    if let Some(msg) = q.regular_message() {
        let _ = bot
            .edit_message_text(msg.chat.id, msg.id, text)
            .parse_mode(ParseMode::Html)
            .await;
        let _ = bot.edit_message_reply_markup(msg.chat.id, msg.id).await;
    }
}

fn append_rejection_audit(deps: &BotDeps, action: &ActionRequest) -> anyhow::Result<()> {
    deps.store.append_audit(&AuditEntry {
        ts: Utc::now(),
        actor: action.actor.clone(),
        action: action.kind.type_name().to_string(),
        target: action
            .kind
            .target_ip()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "-".into()),
        outcome: "rejected".into(),
        detail: action.result.clone().unwrap_or_default(),
        prev_hash: String::new(),
        hash: String::new(),
    })?;
    Ok(())
}

fn icon(state: ActionState) -> &'static str {
    match state {
        ActionState::Executed => "✅",
        ActionState::Simulated => "🧪",
        ActionState::Failed => "❌",
        _ => "ℹ️",
    }
}
