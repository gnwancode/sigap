//! Telegram control surface. The bot is a thin, typed shell over `Store` and
//! `ActionService`: it never builds shell commands and never accepts free-form
//! privileged input.

mod callbacks;
mod commands;
mod format;
pub mod sysstat;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sigap_act::ActionService;
use sigap_core::{ActionKind, ActionRequest, ApprovalManager, Config, Finding, Notifier, Severity};
use sigap_store::Store;
use teloxide::prelude::*;
use teloxide::types::{ChatId, InlineKeyboardButton, InlineKeyboardMarkup, ParseMode};
use tokio::task::JoinHandle;

use callbacks::handle_callback;
use commands::handle_message;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const COMMANDS_PER_MINUTE: usize = 20;

pub struct CommandLimiter {
    inner: Mutex<HashMap<u64, VecDeque<Instant>>>,
}

impl CommandLimiter {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, user_id: u64) -> bool {
        let mut map = self.inner.lock().expect("limiter poisoned");
        let bucket = map.entry(user_id).or_default();
        let now = Instant::now();
        while let Some(front) = bucket.front() {
            if now.duration_since(*front) > StdDuration::from_secs(60) {
                bucket.pop_front();
            } else {
                break;
            }
        }
        if bucket.len() >= COMMANDS_PER_MINUTE {
            return false;
        }
        bucket.push_back(now);
        true
    }
}

impl Default for CommandLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct BotDeps {
    pub cfg: Arc<Config>,
    pub store: Arc<Store>,
    pub actions: Arc<ActionService>,
    pub approvals: Arc<ApprovalManager>,
    pub started_at: DateTime<Utc>,
    pub limiter: Arc<CommandLimiter>,
    pub fim: Option<sigap_fim::FimController>,
    pub vault: Option<Arc<sigap_store::Vault>>,
}

impl BotDeps {
    pub fn new(
        cfg: Arc<Config>,
        store: Arc<Store>,
        actions: Arc<ActionService>,
        approvals: Arc<ApprovalManager>,
        started_at: DateTime<Utc>,
    ) -> Self {
        Self {
            cfg,
            store,
            actions,
            approvals,
            started_at,
            limiter: Arc::new(CommandLimiter::new()),
            fim: None,
            vault: None,
        }
    }

    pub fn with_fim(mut self, fim: sigap_fim::FimController) -> Self {
        self.fim = Some(fim);
        self
    }

    pub fn with_vault(mut self, vault: Arc<sigap_store::Vault>) -> Self {
        self.vault = Some(vault);
        self
    }

    pub fn is_authorized(&self, user_id: u64, chat_id: i64) -> bool {
        self.cfg.telegram.allowed_user_ids.contains(&user_id)
            && self.cfg.telegram.allowed_chat_ids.contains(&chat_id)
    }
}

type HandlerResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// Starts the dispatcher. Returns the notifier used by detectors plus the
/// background task handle.
pub async fn start(
    deps: Arc<BotDeps>,
    token: String,
) -> anyhow::Result<(Arc<TelegramNotifier>, JoinHandle<()>)> {
    let bot = Bot::new(token);
    let me = bot.get_me().await?;
    tracing::info!(bot_id = me.id.0, "telegram bot terhubung");

    let chats: Vec<ChatId> = deps
        .cfg
        .telegram
        .allowed_chat_ids
        .iter()
        .map(|id| ChatId(*id))
        .collect();
    let notifier = Arc::new(TelegramNotifier {
        bot: bot.clone(),
        chats,
        approvals: deps.approvals.clone(),
    });

    let handler = dptree::entry()
        .branch(Update::filter_message().endpoint(handle_message))
        .branch(Update::filter_callback_query().endpoint(handle_callback));

    let mut dispatcher = Dispatcher::builder(bot, handler)
        .dependencies(dptree::deps![deps])
        .build();

    let handle = tokio::spawn(async move {
        dispatcher.dispatch().await;
    });

    Ok((notifier, handle))
}

pub struct TelegramNotifier {
    bot: Bot,
    chats: Vec<ChatId>,
    approvals: Arc<ApprovalManager>,
}

impl TelegramNotifier {
    pub async fn send_text(&self, text: &str) -> anyhow::Result<()> {
        for chat in &self.chats {
            if let Err(err) = self
                .bot
                .send_message(*chat, text)
                .parse_mode(ParseMode::Html)
                .await
            {
                tracing::warn!(error = %err, chat = chat.0, "gagal mengirim pesan Telegram");
            }
        }
        Ok(())
    }

    fn keyboard_for(&self, actions: &[ActionRequest]) -> Option<InlineKeyboardMarkup> {
        let mut rows: Vec<Vec<InlineKeyboardButton>> = Vec::new();
        for action in actions.iter().take(3) {
            let exp = action.expires_at.timestamp().clamp(0, u32::MAX as i64) as u32;
            let token = match self.approvals.issue(&action.short_id, exp) {
                Ok(token) => token,
                Err(err) => {
                    tracing::error!(error = %err, "gagal membuat token approval");
                    continue;
                }
            };
            let approve_label = match &action.kind {
                ActionKind::BanIp { ip, .. } => format!("✅ Blokir {ip}"),
                _ => format!("✅ {}", action.kind.label()),
            };
            rows.push(vec![
                InlineKeyboardButton::callback(approve_label, format!("a{token}")),
                InlineKeyboardButton::callback("🚫 Tolak", format!("r{token}")),
            ]);
            if matches!(action.kind, ActionKind::BanIp { .. }) {
                rows.push(vec![InlineKeyboardButton::callback(
                    "📌 Whitelist IP",
                    format!("w{token}"),
                )]);
            }
        }
        if rows.is_empty() {
            None
        } else {
            Some(InlineKeyboardMarkup::new(rows))
        }
    }
}

#[async_trait]
impl Notifier for TelegramNotifier {
    async fn finding(&self, finding: &Finding, actions: &[ActionRequest]) -> anyhow::Result<()> {
        let text = format::format_finding(finding, actions);
        let keyboard = self.keyboard_for(actions);
        for chat in &self.chats {
            let mut request = self
                .bot
                .send_message(*chat, text.clone())
                .parse_mode(ParseMode::Html);
            if let Some(kb) = keyboard.clone() {
                request = request.reply_markup(kb);
            }
            if let Err(err) = request.await {
                tracing::warn!(error = %err, chat = chat.0, "gagal mengirim alert");
            }
        }
        Ok(())
    }

    async fn action_update(&self, action: &ActionRequest, note: &str) -> anyhow::Result<()> {
        let text = format!(
            "{} <b>{}</b>\n{}",
            severity_badge(action.state.as_str()),
            teloxide::utils::html::escape(&action.kind.label()),
            teloxide::utils::html::escape(note)
        );
        self.send_text(&text).await
    }

    async fn system(&self, text: &str) -> anyhow::Result<()> {
        self.send_text(&teloxide::utils::html::escape(text)).await
    }
}

fn severity_badge(state: &str) -> &'static str {
    match state {
        "executed" => "✅",
        "simulated" => "🧪",
        "failed" => "❌",
        "rejected" => "🚫",
        _ => "ℹ️",
    }
}

/// Notifier used when Telegram is disabled (local development, CI).
pub struct ConsoleNotifier;

#[async_trait]
impl Notifier for ConsoleNotifier {
    async fn finding(&self, finding: &Finding, actions: &[ActionRequest]) -> anyhow::Result<()> {
        let pending = actions
            .iter()
            .map(|a| format!(" -> {}", a.kind.label()))
            .collect::<Vec<_>>()
            .join("");
        println!(
            "\n[ALERT {}] {} ({})\n  target: {} | conf {}%\n  {}{}\n",
            finding.severity.badge(),
            finding.title,
            finding.detector,
            finding.subject,
            finding.confidence,
            finding.detail,
            pending
        );
        Ok(())
    }

    async fn action_update(&self, action: &ActionRequest, note: &str) -> anyhow::Result<()> {
        println!(
            "[ACTION {}] {}: {}",
            action.state.as_str(),
            action.kind.label(),
            note
        );
        Ok(())
    }

    async fn system(&self, text: &str) -> anyhow::Result<()> {
        println!("[SIGAP] {text}");
        Ok(())
    }
}

pub fn parse_command(text: &str) -> Option<(String, Vec<String>)> {
    let trimmed = text.trim();
    let rest = trimmed.strip_prefix('/')?;
    let mut parts = rest.split_whitespace();
    let head = parts.next()?;
    let command = head.split('@').next()?.to_ascii_lowercase();
    if command.is_empty() {
        return None;
    }
    Some((command, parts.map(str::to_string).collect()))
}

pub fn severity_rank(severity: Severity) -> u8 {
    severity.rank()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands_with_bot_suffix_and_args() {
        assert_eq!(
            parse_command("/ban@SigapBot 203.0.113.9 3600"),
            Some(("ban".into(), vec!["203.0.113.9".into(), "3600".into()]))
        );
        assert_eq!(parse_command("/status"), Some(("status".into(), vec![])));
        assert!(parse_command("hello").is_none());
        assert!(parse_command("/").is_none());
    }

    #[test]
    fn authorization_requires_both_lists() {
        let mut cfg = Config::default();
        cfg.telegram.allowed_user_ids = vec![42];
        cfg.telegram.allowed_chat_ids = vec![42];
        let cfg = Arc::new(cfg);
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(sigap_store::Store::open(dir.path().join("s.db")).unwrap());
        let flags = Arc::new(sigap_act::RuntimeFlags::default());
        let fw = Arc::new(sigap_act::NullFirewall);
        let actions = Arc::new(sigap_act::ActionService::new(
            store.clone(),
            fw,
            Arc::new(sigap_core::NeverBan::default()),
            flags,
            vec![],
        ));
        let approvals = Arc::new(ApprovalManager::new([1u8; 32]));
        let deps = BotDeps::new(cfg, store, actions, approvals, Utc::now());
        assert!(deps.is_authorized(42, 42));
        assert!(!deps.is_authorized(43, 42));
        assert!(!deps.is_authorized(42, 43));
    }

    #[test]
    fn limiter_enforces_rate() {
        let limiter = CommandLimiter::new();
        for _ in 0..COMMANDS_PER_MINUTE {
            assert!(limiter.allow(1));
        }
        assert!(!limiter.allow(1));
        assert!(limiter.allow(2));
    }
}
