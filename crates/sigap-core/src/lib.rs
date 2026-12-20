//! Core domain types, configuration, policy and approval primitives for Sigap.
//!
//! This crate is deliberately free of I/O: it defines the vocabulary shared by
//! detectors, the action executor, persistence and the Telegram surface.

pub mod action;
pub mod approval;
pub mod config;
pub mod domain;
pub mod policy;
pub mod ports;

pub use action::{ActionKind, ActionRequest, ActionState};
pub use approval::{ApprovalError, ApprovalManager, Token};
pub use config::{
    AuditConfig, AuthConfig, AuthSourceKind, Config, ConfigError, FimConfig, HardeningConfig,
    LoggingConfig, NetworkConfig, ProcessConfig, ResponderConfig, ResponseMode, StoreConfig,
    TelegramConfig,
};
pub use domain::{Finding, Severity, Subject};
pub use policy::{Decision, NeverBan, PolicyEngine};
pub use ports::Notifier;
