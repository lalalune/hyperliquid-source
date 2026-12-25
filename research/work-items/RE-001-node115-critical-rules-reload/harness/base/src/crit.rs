//! The rules that silence critical messages; their reload and first load are generated in this crate.
use crate::file_mod_time_tracker::{FileModTimeTracker, Tracked};
use serde::{Deserialize, Serialize};

/// One rule: two words that need no drop and the texts that must match. Layout stand-in.
#[derive(Deserialize, Serialize, Default)]
pub struct Ignore { pub until: u64, pub other: u64, pub required_matches: Vec<String> }

#[derive(Deserialize, Serialize, Default)]
pub struct CritMsgIgnores(pub Vec<Ignore>);
impl Tracked for CritMsgIgnores { const NAME: &'static str = "crit_msg_ignore"; }

/// Two callers keep the reload out of line.
#[inline(never)]
pub fn reload(t: &mut FileModTimeTracker<CritMsgIgnores>) -> bool { t.reload_if_changed() }
#[inline(never)]
pub fn unchanged(t: &mut FileModTimeTracker<CritMsgIgnores>) -> bool { !t.reload_if_changed() }

/// The second user of the reader, as in the node (0x154a535).
#[inline(never)]
pub fn start() -> FileModTimeTracker<CritMsgIgnores> { FileModTimeTracker::tracked() }
