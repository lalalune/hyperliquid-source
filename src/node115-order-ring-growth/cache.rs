//! Level prefix and slab records are little-endian byte views. Native pointers
//! stay opaque. Only the caller can perform the indicated map release.
use crate::consume::Threshold;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    Empty,
    Flat { address: u64, bytes: u64 },
    Tree { root: u64, height: u64, count: u64 },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Cycle;

fn word(record: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(record[at..at + 8].try_into().unwrap())
}

/// On a normal release return, restore the empty map and discard all live
/// ring rows without touching allocation or capacity. Returns whether the
/// caller should evaluate a remaining ring. A cyclic ready chain is a local
/// rejection and leaves the level unchanged.
pub fn advance(
    level: &mut [u8; 0x70],
    slab: &[[u8; 0x110]],
    threshold: Threshold,
    release: impl FnOnce(Release),
) -> Result<bool, Cycle> {
    let mut tag = word(level, 0x20);
    let mut index = word(level, 0x28);
    let mut copied = 0;
    if tag as u32 == 1 {
        loop {
            let Some(slot) = slab.get(index as usize) else {
                tag = 0;
                break;
            };
            if slot[..4] == 2u32.to_le_bytes() {
                tag = 0;
                break;
            }
            if threshold.limit < word(slot, 0xb8).saturating_add(threshold.offset) {
                break;
            }
            if copied == slab.len() {
                return Err(Cycle);
            }
            tag = word(slot, 0x10);
            index = word(slot, 0x18);
            copied += 1;
            if tag == 0 || (copied == 1 && tag != 1) {
                break;
            }
        }
        level[0x20..0x28].copy_from_slice(&tag.to_le_bytes());
        level[0x28..0x30].copy_from_slice(&index.to_le_bytes());
    }
    if copied != 0 {
        let address = word(level, 0x58);
        release(match word(level, 0x50) {
            0 => Release::Empty,
            0x8000_0000_0000_0000 => Release::Tree {
                root: address,
                height: if address == 0 { 0 } else { word(level, 0x60) },
                count: if address == 0 { 0 } else { word(level, 0x68) },
            },
            capacity => Release::Flat {
                address,
                bytes: capacity.wrapping_mul(24),
            },
        });
        level[0x50..0x70].fill(0);
        level[0x58] = 8;
        level[0x40..0x50].fill(0);
    }
    Ok(word(level, 0x48) != 0)
}

#[test]
fn cycle_is_local_failure() {
    let mut level = [0; 0x70];
    level[0x20] = 1;
    let before = level;
    let mut slot = [0; 0x110];
    slot[0x10] = 1;
    let t = Threshold::from_context([0; 12], 0.);
    assert_eq!(advance(&mut level, &[slot], t, |_| panic!()), Err(Cycle));
    assert_eq!(level, before);
}

/// Registration branch after maintenance in the two insert owners.
/// Kind one needs the tracked path instead. The shared insert receives
/// a private copy and a zero carry. It can update the level before the
/// owner tests the low byte of the cache tag.
pub fn register(
    level: &mut [u8; 0x70],
    order: &[u8; 0x110],
    insert: impl FnOnce(&mut [u8; 0x70], &mut [u8; 0x110], u64) -> u64,
) -> Option<u64> {
    if order[0xd8..0xdc] == 1u32.to_le_bytes() {
        return None;
    }
    let mut copy = *order;
    let result = insert(level, &mut copy, 0);
    if level[0x20] == 0 {
        level[0x20..0x28].copy_from_slice(&1u64.to_le_bytes());
        level[0x28..0x30].copy_from_slice(&result.to_le_bytes());
    }
    Some(result)
}

#[test]
fn registration_reads_the_post_insert_byte() {
    let mut level = [0; 0x70];
    let mut order = [0; 0x110];
    order[0xd8] = 1;
    assert_eq!(register(&mut level, &order, |_, _, _| panic!()), None);
    order[0xd9] = 1;
    level[0x20] = 1;
    let result = register(&mut level, &order, |level, copy, carry| {
        assert_eq!(carry, 0);
        copy[0] = 10;
        level[0x20] = 0;
        level[0x21] = 2;
        42
    });
    assert_eq!(order[0], 0);
    assert_eq!(result, Some(42));
    assert_eq!(word(&level, 0x20), 1);
    assert_eq!(word(&level, 0x28), 42);
    assert_eq!(register(&mut level, &order, |_, _, _| 0), Some(0));
    assert_eq!(word(&level, 0x28), 42);
}
