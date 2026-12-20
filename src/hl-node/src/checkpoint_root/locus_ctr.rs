//! Locus child 10 `ctr` at Locus +0xa78: descriptor 0x64794c0 (0x100 bytes),
//! constructor 0x3d251d0 ([0x3d251d0, 0x3d2523b)), visitor 0x3d2e000
//! ([0x3d2e000, 0x3d2e17c)), packet RE-009-i11359-compact-locus-ctr.
//!
//! All 30 leaves live inline inside the 0x100-byte struct with zero heap
//! allocations (`drop == 0` on every descriptor in the subtree):
//! - Top-level `ctr` (8 lanes, runner 0x41ae850): qwords `tn`, `vn`, `tc`,
//!   `sc`, `to`, `so` at +0xc8..+0xf8, nested `ac` at +0x00 (0xc8 bytes),
//!   and qword `ad` at +0xf8.
//! - `ctr.ac` (descriptor 0x6479650, constructor 0x3b83200, visitor
//!   0x3b83280, 9 lanes, runner 0x41ad3c0): four qwords `p`, `m`, `l`, `L` at
//!   +0x30..+0x50, three 5-word groups `M`, `b`, `c` at +0x50, +0x78, +0xa0
//!   (descriptor 0x6474178, constructor 0x3b83430, visitor 0x3b83490, 5 lanes,
//!   runner 0x41ad070), and two `(word, Time)` pairs `s`, `t` at +0x00, +0x18
//!   (descriptor 0x64741a0, constructor 0x41f7be0, visitor 0x4306a30, 2 lanes,
//!   runner 0x41ae280).
//! - Leaf writers: qwords via 0x14199b0 (descriptors 0x6473ff8 and 0x6482968);
//!   clocks via 0x3d5e950 -> slot 0x64df5a0 -> 0x141b1e0 (descriptor 0x6482708,
//!   12 bytes at pair +0x08..+0x14; tail padding +0x14..+0x18 is unread).
use super::{clocks::clock, group};
use node115_abci::abci_hash::{ReductionNode, blake3_hash};

/// Offset of `ctr` from the Locus base (`captures.tsv` row 0.10).
pub(super) const CTR: usize = 0xa78;
/// Descriptor 0x64794c0 size (`[0xa78, 0xb78)`, immediately before `qus`).
pub(super) const CTR_LEN: usize = 0x100;

/// Top-level `ctr` field offsets (visitor 0x3d2e000, runner 0x41ae850).
const TN: usize = 0xc8;
const VN: usize = 0xd0;
const TC: usize = 0xd8;
const SC: usize = 0xe0;
const TO: usize = 0xe8;
const SO: usize = 0xf0;
const AC: usize = 0x0;
const AC_LEN: usize = 0xc8;
const AD: usize = 0xf8;

/// `ctr.ac` child offsets (visitor 0x3b83280, runner 0x41ad3c0).
const AC_WORDS: [usize; 4] = [0x30, 0x38, 0x40, 0x48];
const AC_GROUPS: [usize; 3] = [0x50, 0x78, 0xa0];
const AC_GROUP_LEN: usize = 0x28;
const AC_PAIRS: [usize; 2] = [0x0, 0x18];
const AC_PAIR_LEN: usize = 0x18;

/// Five-word activity group offsets (visitor 0x3b83490, runner 0x41ad070):
/// `t`, `s`, `c`, `u`, `l`.
const GROUP_WORDS: [usize; 5] = [0x0, 0x8, 0x10, 0x18, 0x20];

/// `(word, Time)` pair offsets (visitor 0x4306a30, runner 0x41ae280):
/// `n` at +0x00 and 12-byte `PackedDateTime` `t` at +0x08..+0x14.
const PAIR_WORD: usize = 0x0;
const PAIR_CLOCK: usize = 0x8;
const CLOCK_LEN: usize = 0xc;

fn qword(bytes: &[u8], at: usize) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(&bytes[at..at + 8]))
}

fn five_words(bytes: &[u8]) -> ReductionNode {
    group(GROUP_WORDS.map(|at| Some(qword(bytes, at))))
}

fn clock_pair(bytes: &[u8]) -> ReductionNode {
    group([
        Some(qword(bytes, PAIR_WORD)),
        Some(clock(&bytes[PAIR_CLOCK..PAIR_CLOCK + CLOCK_LEN])),
    ])
}

fn activity(bytes: &[u8]) -> ReductionNode {
    group([
        Some(qword(bytes, AC_WORDS[0])),
        Some(qword(bytes, AC_WORDS[1])),
        Some(qword(bytes, AC_WORDS[2])),
        Some(qword(bytes, AC_WORDS[3])),
        Some(five_words(
            &bytes[AC_GROUPS[0]..AC_GROUPS[0] + AC_GROUP_LEN],
        )),
        Some(five_words(
            &bytes[AC_GROUPS[1]..AC_GROUPS[1] + AC_GROUP_LEN],
        )),
        Some(five_words(
            &bytes[AC_GROUPS[2]..AC_GROUPS[2] + AC_GROUP_LEN],
        )),
        Some(clock_pair(&bytes[AC_PAIRS[0]..AC_PAIRS[0] + AC_PAIR_LEN])),
        Some(clock_pair(&bytes[AC_PAIRS[1]..AC_PAIRS[1] + AC_PAIR_LEN])),
    ])
}

pub(super) fn subtree(field: &[u8]) -> ReductionNode {
    assert_eq!(field.len(), CTR_LEN);
    group([
        Some(qword(field, TN)),
        Some(qword(field, VN)),
        Some(qword(field, TC)),
        Some(qword(field, SC)),
        Some(qword(field, TO)),
        Some(qword(field, SO)),
        Some(activity(&field[AC..AC + AC_LEN])),
        Some(qword(field, AD)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_abci::abci_hash::ReductionRow;

    fn leaf_count(node: &ReductionNode) -> usize {
        match node {
            ReductionNode::Leaf(_) => 1,
            ReductionNode::Nested(rows) => rows.iter().map(|r| leaf_count(&r.value)).sum(),
        }
    }

    #[test]
    fn zero_field_emits_dense_thirty_leaf_tree() {
        let tree = subtree(&[0u8; CTR_LEN]);
        assert_eq!(leaf_count(&tree), 30);
        let ReductionNode::Nested(top) = &tree else {
            panic!("ctr is a branch");
        };
        assert_eq!(top.len(), 8);
        assert!(top.iter().enumerate().all(|(i, r)| r.index == i as u64));
        let ReductionNode::Nested(ac_rows) = &top[6].value else {
            panic!("ctr.ac is a branch");
        };
        assert_eq!(ac_rows.len(), 9);
        for (i, row) in ac_rows.iter().enumerate() {
            assert_eq!(row.index, i as u64);
            match i {
                0..=3 => assert!(matches!(row.value, ReductionNode::Leaf(_))),
                4..=6 => {
                    let ReductionNode::Nested(g) = &row.value else {
                        panic!("ac[{i}] is a 5-word branch");
                    };
                    assert_eq!(g.len(), 5);
                }
                7..=8 => {
                    let ReductionNode::Nested(p) = &row.value else {
                        panic!("ac[{i}] is a 2-child clock pair");
                    };
                    assert_eq!(p.len(), 2);
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn pair_tail_padding_and_clock_flag_nibbles_are_ignored() {
        let mut a = [0u8; CTR_LEN];
        let mut b = [0u8; CTR_LEN];
        // Populate both clock pairs with distinct dates (2000-02-29 and 1969-12-31).
        let dates = [(2000i32 << 13) | (60 << 4), (1969i32 << 13) | (365 << 4)];
        for (idx, (&pair_off, &date)) in AC_PAIRS.iter().zip(&dates).enumerate() {
            let clk = AC + pair_off + PAIR_CLOCK;
            a[clk..clk + 4].copy_from_slice(&date.to_le_bytes());
            a[clk + 4..clk + 8].copy_from_slice(&(idx as u32 * 123 + 7).to_le_bytes());
            a[clk + 8..clk + 12].copy_from_slice(&(0x8000_0001u32 + idx as u32).to_le_bytes());
            b[clk..clk + 12].copy_from_slice(&a[clk..clk + 12]);
            // Flip all four unread low flag bits in the packed date word.
            b[clk] ^= 0x0f;
            // Fill all four unread tail padding bytes (+0x14..+0x18).
            let pad = AC + pair_off + PAIR_CLOCK + CLOCK_LEN;
            b[pad..pad + 4].fill(0xa5);
        }
        assert_eq!(subtree(&a), subtree(&b));
    }

    #[test]
    fn clock_pair_matches_explicit_unix_encoding() {
        let mut buf = [0u8; AC_PAIR_LEN];
        buf[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        // 2000-02-29T23:59:59 + frac 0x12345678, low flag nibble 0xf ignored.
        let date = (2000i32 << 13) | (60 << 4) | 0xf;
        let secs = 86_399u32;
        let frac = 0x1234_5678u32;
        buf[8..12].copy_from_slice(&date.to_le_bytes());
        buf[12..16].copy_from_slice(&secs.to_le_bytes());
        buf[16..20].copy_from_slice(&frac.to_le_bytes());
        buf[20..24].copy_from_slice(&[0xff; 4]);

        let unix: i64 = 951_782_400 + i64::from(secs);
        let mut clock_bytes = [0u8; 12];
        clock_bytes[..8].copy_from_slice(&unix.to_le_bytes());
        clock_bytes[8..].copy_from_slice(&frac.to_le_bytes());

        assert_eq!(
            clock_pair(&buf),
            ReductionNode::Nested(vec![
                ReductionRow {
                    index: 0,
                    value: ReductionNode::Leaf(blake3_hash(&u64::MAX.to_le_bytes())),
                },
                ReductionRow {
                    index: 1,
                    value: ReductionNode::Leaf(blake3_hash(&clock_bytes)),
                },
            ])
        );
    }
}
