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

/// Logical projection of the state words touched by the verified restore path.
/// The suffixes identify native offsets. This is not a serialized state layout.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RestoreFields {
    pub height_10: u64,
    pub counter_18: u64,
    pub saved_20: u64,
    pub persisted_height_28: u64,
    pub current_30: u64,
    pub staking_df0: u64,
    pub subsystem_ef8: u64,
    pub scheduled_freeze_10e8: u64,
    pub marker_39b0: u8,
    pub lhvt_seal_3e28: u16,
    pub advt_seal_3ee0: u16,
}

/// Boundary hooks executed by [`restore_verified_state`].
pub trait RestoreRuntime {
    type Found;
    type LoadContext;
    type Decoded;
    type State;
    type Error: Debug;

    fn ensure_config_initialized();
    fn find_checkpoint(dir: &String, height: u64) -> Option<Self::Found>;
    fn resolve_state_tag(tag: &&str) -> String;
    /// Path loader at 0x422e410. Only its success payload reaches the builder.
    fn decode_checkpoint(tag: &str) -> Result<Box<Self::Decoded>, Self::Error>;
    /// Materializer at 0x3c2e860. Its result has no second error discriminant.
    fn materialize(
        decoded: Self::Decoded,
        found: Self::Found,
        ctx: Self::LoadContext,
    ) -> Self::State;

    fn fields(state: &mut Self::State) -> &mut RestoreFields;
    fn prepare_staking(state: &mut Self::State, value: u64);
    fn finish_staking(state: &mut Self::State);
    fn reset_ed8(state: &mut Self::State, value: u64);
    fn reset_40c0(state: &mut Self::State);
}

/// The parameter order matters on early return and unwind. The loader
/// boundary at 0x3c13520 releases the context before the found checkpoint.
fn load_state<R: RestoreRuntime>(
    tag: &str,
    found: R::Found,
    ctx: R::LoadContext,
) -> Result<Box<R::State>, R::Error> {
    let decoded = R::decode_checkpoint(tag)?;
    let state = R::materialize(*decoded, found, ctx);
    Ok(Box::new(state))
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
    let mut state = load_state::<R>(&tag, found, ctx).unwrap();
    drop(tag);
    let fields = R::fields(&mut state);
    assert_eq!(fields.persisted_height_28, height);
    fields.height_10 = height;
    fields.counter_18 = fields.counter_18.saturating_add(1);
    let value = fields.current_30;
    fields.saved_20 = value;
    fields.scheduled_freeze_10e8 = 0;
    fields.staking_df0 = value;
    R::prepare_staking(&mut state, value);
    R::finish_staking(&mut state);

    // The second load at 0x3c12931 follows both staking calls.
    let fields = R::fields(&mut state);
    let refreshed = fields.current_30;
    fields.subsystem_ef8 = refreshed;
    R::reset_ed8(&mut state, refreshed);
    R::reset_40c0(&mut state);

    let fields = R::fields(&mut state);
    fields.lhvt_seal_3e28 = 0;
    fields.advt_seal_3ee0 = 0;
    fields.marker_39b0 = POST_RESTORE_MARKER;
    state
}
