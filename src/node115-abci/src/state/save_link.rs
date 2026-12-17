//! Periodic ABCI state save, directory ensure, link handoff, and structured
//! `"linked abci state"` warning at node #115:
//! - `0x22ed1f0..0x22ed70a` (1,306 B, FDE `0x10ef86c`, live monomorphization)
//! - `0x5485a60..0x5485f7f` (1,311 B, FDE `0x1352f1c`, slow monomorphization 1)
//! - `0x5485f80..0x548649f` (1,311 B, FDE `0x1352f70`, slow monomorphization 2)
//!
//! All three FDEs carry `l1/src/abci/state.rs:201:9` (directory-ensure caller)
//! and `state.rs:201:32` (`Result::unwrap()` panic site). External save,
//! directory, link, wall-clock, and logging calls are modeled as boundary hooks
//! via [`SaveLinkRuntime`].

use std::fmt::Debug;

/// State tag literal passed to the link target path resolver (`0x642d328` / `0x64aa220`).
pub const ABCI_LINK_STATE_TAG: &str = "abci_state";

/// 32-byte inner payload returned inside [`SaveLinkResult`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SaveLinkInner {
    pub secondary: String,
    pub meta: u64,
}

/// 56-byte return value produced by the inner save closure (`0x26a23d0`,
/// `0x4e49960`, `0x4e45a30`) and returned after linking and logging.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SaveLinkResult {
    pub primary: String,
    pub inner: SaveLinkInner,
}

/// Boundary operations executed by [`save_and_link_state`].
pub trait SaveLinkRuntime {
    type State;
    type Error: Debug;

    fn state_height(state: &Self::State) -> u64;
    fn periodic_fln_and_dir(height: u64) -> (String, String);
    fn resolve_state_tag(tag: &&str) -> String;
    fn run_save_closure(
        state: &&Self::State,
        slot: &mut u64,
        periodic_fln: &String,
        mode: u32,
    ) -> SaveLinkResult;
    fn ensure_dir_exists(dir: &str) -> Result<(), Self::Error>;
    fn link_file(periodic_fln: &str, fln: &str) -> Result<(), Self::Error>;
    fn log_linked_state(desc: &str, periodic_fln: &String, fln: &String, height: u64);
}

/// Execute the exact save, directory-ensure (`unwrap`), best-effort link
/// (ignoring errors), and structured warning sequence verified in
/// `0x22ed1f0`, `0x5485a60`, and `0x5485f80`.
#[inline(always)]
pub fn save_and_link_state<R: SaveLinkRuntime>(
    state: &&R::State,
    desc: &str,
) -> SaveLinkResult {
    let height = R::state_height(*state);
    let (periodic_fln, periodic_dir) = R::periodic_fln_and_dir(height);
    let fln = R::resolve_state_tag(&ABCI_LINK_STATE_TAG);
    let SaveLinkResult { primary, inner } = {
        let mut slot = 0u64;
        R::run_save_closure(state, &mut slot, &periodic_fln, 1)
    };
    R::ensure_dir_exists(&periodic_dir).unwrap();
    let _ = R::link_file(&periodic_fln, &fln);
    R::log_linked_state(desc, &periodic_fln, &fln, height);
    SaveLinkResult { primary, inner }
}
