//! Live watch: root collector (gathers only) and unprivileged analyzer (judges, alerts).

pub mod agents;
pub mod analyzer;
pub mod collector;
pub mod detect;
pub mod explain;
pub mod notify;
pub mod spool;
pub mod tiers;
pub mod view;
