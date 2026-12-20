use async_trait::async_trait;

use crate::action::ActionRequest;
use crate::domain::Finding;

/// Outbound notification surface (Telegram in production, console in tests).
#[async_trait]
pub trait Notifier: Send + Sync {
    async fn finding(&self, finding: &Finding, actions: &[ActionRequest]) -> anyhow::Result<()>;
    async fn action_update(&self, action: &ActionRequest, note: &str) -> anyhow::Result<()>;
    async fn system(&self, text: &str) -> anyhow::Result<()>;
}
