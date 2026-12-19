//! The user checks node #115 applies to a decoded CoreWriter action before pushing it
//! (`0x38c01c4..0x38c0245` in the parser `0x38bf120`). Evidence and interpreted cases:
//! `research/work-items/RE-011-i3918-corewriter-user-gate`.
//!
//! The parser context fields are copies of `Exchange` fields (`0x2c712c0..0x2c71310`, copied by the block
//! builder `0x29a6b90` at `0x29a6cfb..0x29a6d3a`): `ctx+0x40` = `+0x4018` `multi_sig_tracker`, `ctx+0x38` =
//! `+0x968` `locus.ust`, `ctx+0x28` = `+0xa18` `locus.vlt` (state-encoder names from
//! `RE-009-state-encoder-layout-115`).

/// Why a decoded action is dropped. The checks run in this order and stop at the first refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreWriterUserRefusal {
    /// `0x3bf1e20(multi_sig_tracker, user)` returned a row (`0x38c01f0`: `test rax, rax; jne`).
    MultiSigUser,
    /// `0x46dc450(locus.ust, user)` found no user state (`0x38c020a`: `test al, al; je`).
    UnknownUser,
    /// `0x3cb1c20(locus.vlt, user)` found a vault (`0x38c0243`: `test al, al; jne`).
    VaultUser,
}

/// Lookups of the CoreWriter caller (the emitting EVM sender, topic 1) in the three `Exchange` maps.
pub trait CoreWriterUserState {
    fn is_multi_sig(&self, user: &[u8; 20]) -> bool;
    fn has_user_state(&self, user: &[u8; 20]) -> bool;
    fn is_vault(&self, user: &[u8; 20]) -> bool;
}

/// `Ok(())` when #115 pushes the action, otherwise the first failing check. A refused action is dropped
/// (`0x38f74f0`) and nothing is pushed; the log is not reported anywhere else by the parser.
pub fn core_writer_user_gate(
    state: &impl CoreWriterUserState,
    user: &[u8; 20],
) -> Result<(), CoreWriterUserRefusal> {
    if state.is_multi_sig(user) {
        return Err(CoreWriterUserRefusal::MultiSigUser);
    }
    if !state.has_user_state(user) {
        return Err(CoreWriterUserRefusal::UnknownUser);
    }
    if state.is_vault(user) {
        return Err(CoreWriterUserRefusal::VaultUser);
    }
    Ok(())
}
