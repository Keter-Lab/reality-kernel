//! Reality Kernel policy.
//!
//! - [`net`]: the TOML policy file, validated and compiled into BPF map
//!   contents, and the reference evaluator the kernel is checked against.
//! - [`summary`]: what a profile allows and denies, for reports.

pub mod net;
pub mod summary;
