//! SignedGates::rules projection of 0x59d6b80 on initialized snapshots.
use std::collections::BTreeSet;

/// Proposer receives state, successor round and stake round and returns
/// the entire scratch image. On mismatch the hook must perform the second
/// variant-zero digest and diagnostic. Resolve hashes from the same block
/// in storage order. The QC hook can be built with NestedScratch::admission.
/// The timeout hook receives the high QC, row header and round together.
#[allow(clippy::too_many_arguments)]
pub fn replay_rules(
    out: &mut [u8; 72],
    block: &[u8; 376],
    state: u64,
    proposer: impl FnOnce(u64, u64, u64) -> [u8; 72],
    mismatch: impl FnOnce(&[u8; 20]),
    hashes: &[[u8; 32]],
    timeout: impl FnOnce(&mut [u8; 72], &[u8; 144], u64),
    nested: impl FnOnce(&mut [u8; 72], &[u8; 104], u64),
) {
    const NONE: u64 = (1 << 63) + 1;
    let word = |i: usize| u64::from_le_bytes(block[i..i + 8].try_into().unwrap());
    let simple = word(24) == NONE;
    let extra = !simple && word(168) != NONE;
    let parent = word(if simple { 80 } else { 160 });
    let stake = word(if simple {
        96
    } else if extra {
        232
    } else {
        88
    });
    let mut scratch = proposer(state, parent.saturating_add(1), stake);
    if scratch[0] != 46 {
        *out = scratch;
        return;
    }
    let actual = &block[284..304];
    if actual != &scratch[1..21] {
        mismatch(scratch[1..21].try_into().unwrap());
        out[1..21].copy_from_slice(actual);
        out[21..41].copy_from_slice(&scratch[1..21]);
        out[0] = 13;
        return;
    }
    let count = word(16);
    if count > 100 {
        out[0] = 41;
        out[8..16].copy_from_slice(&count.to_le_bytes());
        return;
    }
    assert_eq!(hashes.len() as u64, count, "inconsistent hash snapshot");
    let mut seen = BTreeSet::new();
    for hash in hashes {
        // rsp+0x10 is reused for the insertion key, TC and optional QC.
        scratch[..32].copy_from_slice(hash);
        if !seen.insert(hash) {
            out[1..33].copy_from_slice(hash);
            out[0] = 42;
            return;
        }
    }
    if simple {
        nested(out, block[32..136].try_into().unwrap(), state);
        return;
    }
    if extra {
        let round = word(216);
        if round <= word(72) || round >= parent {
            out[0] = 12;
            out[8..16].copy_from_slice(&round.to_le_bytes());
            return;
        }
    }
    timeout(&mut scratch, block[24..168].try_into().unwrap(), state);
    if scratch[0] == 46 && extra {
        nested(&mut scratch, block[168..272].try_into().unwrap(), state);
    }
    if scratch[0] == 46 {
        out[0] = 46;
    } else {
        *out = scratch;
    }
}
