//! File integrity monitoring, canary files, ransomware burst detection and
//! decoy trap ports.

pub mod baseline;
pub mod canary;
pub mod engine;
pub mod hash;
pub mod trap;

pub use engine::{start, FimCommand, FimController};
