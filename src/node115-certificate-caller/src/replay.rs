//! Normal-return replay of the #115 caller at 0x4fae100.
use super::finish;

const ABSENT: u64 = 0x8000_0000_0000_0001;

/// Supply synthetic initialized bytes through the end of the nested hash.
/// Each earlier gate returns the entire 72-byte scratch record. A rejected
/// record is forwarded verbatim. Local decisions touch only the tag.
/// Digest replays receive the identical block prefix for variant zero.
/// The state word is the value observed at the mismatch load. The callback
/// represents the slow path through 0x64df9f0, including any waiting.
/// No pointer from a snapshot is dereferenced.
#[allow(clippy::too_many_arguments)]
pub fn replay_caller(
    out: &mut [u8; 72],
    block: &[u8; 0x1e0],
    expected_parent: [u8; 32],
    caller_round: u64,
    front: impl FnOnce(&[u8]) -> [u8; 72],
    nested: impl FnOnce(&[u8]) -> [u8; 72],
    mut digest: impl FnMut(&[u8]) -> [u8; 32],
    state: u32,
    slow_path: impl FnOnce(),
) {
    let first = front(block);
    if first[0] != 0x2e {
        *out = first;
        return;
    }
    let second = nested(&block[0x178..]);
    if second[0] != 0x2e {
        *out = second;
        return;
    }
    let word = |i: usize| u64::from_le_bytes(block[i..i + 8].try_into().unwrap());
    let hash = |i: usize| block[i..i + 32].try_into().unwrap();
    let (parent, round) = if word(0x18) == ABSENT {
        (0x20, 0x50)
    } else if word(0xa8) == ABSENT {
        (0x18, 0xa0)
    } else {
        (0xa8, 0xa0)
    };
    let result = finish::<()>(
        hash(parent + 0x48),
        expected_parent,
        hash(0x1c0),
        word(round),
        caller_round,
        || digest(block),
        || {
            if state != 0 {
                slow_path();
            }
        },
    );
    out[0] = result.raw_tag().unwrap();
}
