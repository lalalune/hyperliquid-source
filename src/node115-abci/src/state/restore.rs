//! Verified checkpoint state restore and post-restore reset sequence at node #115
//! `0x3c12800..0x3c12af5` (`l1/src/abci/state.rs:76..82`).
//!
//! The external lookup, loader, and subsystem hooks are boundaries modeled via
//! [`RestoreRuntime`]. Unresolved native semantics of the lazy initializer at
//! `0x64f01c0` (`0x1568de0`), the `+0x39b0 = 2` state marker, and the four
//! post-restore subsystem calls (`0x420b9c0`, `0x3c374e0`, `0x420b900`, `0x3bec320`)
//! remain open and are not overclaimed here.

use std::fmt::Debug;

/// State tag literal passed to the loader path resolver (`0x6476768 -> 0x7bb4f8`).
pub const ABCI_STATE_TAG: &str = "abci_state";

/// Post-restore marker stored at `[S + 0x39b0]` (`0x3c1296f`).
pub const POST_RESTORE_MARKER: u8 = 2;

/// Owned checkpoint restore request (`dir` + requested `height`).
#[repr(C)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreRequest {
    pub dir: String,
    pub height: u64,
}

/// Boundary hooks executed by [`restore_verified_state`].
pub trait RestoreRuntime {
    type Found;
    type LoadContext;
    type State;
    type Error: Debug;

    fn ensure_config_initialized();
    fn find_checkpoint(dir: &String, height: u64) -> Option<Self::Found>;
    fn resolve_state_tag(tag: &&str) -> String;
    fn load_state(
        tag: &str,
        found: Self::Found,
        ctx: Self::LoadContext,
    ) -> Result<Box<Self::State>, Self::Error>;

    fn persisted_height(state: &Self::State) -> u64;
    fn apply_post_restore_resets(state: &mut Self::State, height: u64);
}

/// Restore a boxed ABCI state checkpoint, assert exact persisted height equality,
/// and apply the ordered post-restore resets before returning ownership.
#[inline(always)]
pub fn restore_verified_state<R: RestoreRuntime>(
    request: RestoreRequest,
    ctx: R::LoadContext,
) -> Box<R::State> {
    R::ensure_config_initialized();
    let height = request.height;
    let dir = request.dir;
    let found = R::find_checkpoint(&dir, height).unwrap();
    let tag = R::resolve_state_tag(&ABCI_STATE_TAG);
    let mut state = R::load_state(&tag, found, ctx).unwrap();
    drop(tag);
    let persisted = R::persisted_height(&state);
    assert_eq!(persisted, height);
    R::apply_post_restore_resets(&mut state, height);
    state
}
