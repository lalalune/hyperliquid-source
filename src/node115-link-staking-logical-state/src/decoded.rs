//! Adapter for the result of the selected node #115 struct decoder.
use node115_link_staking_logical_state::{Key, Mode, Outcome, Relation, apply};
use std::collections::{BTreeMap, BTreeSet};

/// Project the LinkStakingUser struct decoder's 64-byte result into the
/// logical transition. The input is a fully initialized snapshot, never wire
/// bytes. The caller supplies the forwarded key and handles admission.
///
/// None denotes the decoder error arm (Action word 0xe2). No key or state
/// is inspected on that arm. Some includes ordinary link rejections.
/// Valid successful decoder outputs carry a boolean at +0x3d.
pub fn apply_decoded(
    decoded: &[u8; 64],
    caller_key: Key,
    stake_keys: &BTreeSet<Key>,
    relations: &mut BTreeMap<Key, Relation>,
) -> Option<Outcome> {
    let mode = match decoded[0x3d] {
        2 => return None,
        0 => Mode::Request,
        _ => Mode::Finalize,
    };
    let mut payload_key = [0; 20];
    payload_key.copy_from_slice(&decoded[0x28..0x3c]);
    Some(apply(mode, caller_key, payload_key, stake_keys, relations))
}
