// MIT; independently authored native-layout premium caller. External helpers
// are explicit contracts, not recovered implementations or native ABI claims.
#![allow(clippy::missing_safety_doc)]
use std::ptr::{read_unaligned as read, write_unaligned as write};

unsafe extern "C-unwind" {
    fn premium_hash(a: u64, b: u64, key: u64) -> u64;
    fn premium_probe(owner: *const u8, hash: u64, key: *const u64) -> Probe;
    fn premium_impact(book: *const u8, target: *const u64, side: *const u8) -> u64;
    fn premium_once();
    fn premium_fault(kind: u64, index: u64, length: u64) -> !;
    static PREMIUM_ONCE: u32;
}
#[repr(C)]
pub struct Probe {
    pub tag: u64,
    pub index: u64,
}
#[inline(always)]
unsafe fn word(p: *const u8, offset: usize) -> u64 {
    unsafe { read(p.add(offset).cast()) }
}
#[inline(always)]
unsafe fn byte(p: *const u8, offset: usize) -> u8 {
    unsafe { *p.add(offset) }
}
#[inline(always)]
fn scale(decimals: u8) -> f64 {
    if decimals >= 7 {
        unsafe { premium_fault(1, decimals as u64, 7) }
    }
    [1., 10., 100., 1000., 10000., 100000., 1000000.][6 - decimals as usize]
}
#[inline(always)]
fn maximum(a: f64, b: f64) -> f64 {
    if a > b {
        a
    } else {
        b
    }
}
#[inline(always)]
fn minimum(a: f64, b: f64) -> f64 {
    if a < b {
        a
    } else {
        b
    }
}

/// Safety: valid stable native owner/metadata/book/ordered B-tree layouts,
/// initialized output, and helpers respecting their declared contracts.
/// Callbacks may change the selected metadata byte; it is re-read after impacts.
#[unsafe(no_mangle)]
pub unsafe extern "C-unwind" fn native_premium(
    out: *mut u64,
    owner: *const u8,
    asset: u64,
    oracle: u64,
    book: *const u8,
    metadata: *const u8,
) -> *mut u64 {
    unsafe {
        let mode = byte(owner, 0x168);
        let local = asset % 10000;
        if asset / 10000 != word(metadata, 0x50) || local >= word(metadata, 0x10) {
            premium_fault(0, local, word(metadata, 0x10));
        }
        let market = (word(metadata, 8) as *const u8).add(local as usize * 32);
        let reference = oracle as f64 / scale(byte(market, 0x1d));
        if reference == 0.0 {
            if read(&raw const PREMIUM_ONCE) != 0 {
                premium_once();
            }
            write(out.add(1), 0);
            return out;
        }
        let length = word(owner, 0x10);
        let entries = word(owner, 8) as *const u8;
        let selected = if length == 0 {
            None
        } else if length == 1 {
            if word(entries, 8) == asset {
                Some(0)
            } else {
                None
            }
        } else {
            let hash = premium_hash(word(owner, 0x38), word(owner, 0x40), asset);
            let hit = premium_probe(owner, hash, &asset);
            if hit.tag & 1 == 0 {
                None
            } else {
                if hit.index >= length {
                    premium_fault(2, hit.index, length);
                }
                Some(hit.index)
            }
        };
        let target = match selected {
            Some(i) => word(word(owner, 8) as *const u8, i as usize * 24 + 16),
            None => word(owner, 0x148),
        };
        let first = premium_impact(book, &target, book.add(0xa8));
        let second = premium_impact(book, &target, book.add(0xc8));
        if first == 0 || second == 0 {
            write(out.add(1), 0);
            return out;
        }
        let divisor = scale(byte(market, 0x1d));
        let a = first as f64 / divisor;
        let b = second as f64 / divisor;
        let mut value = if mode != 0 {
            (maximum(a - reference, 0.) - maximum(-(b - reference), 0.)) / reference
        } else {
            let half_max = f64::from_bits(0x7fdfffffffffffff);
            let mid = if a.abs() <= half_max && b.abs() <= half_max {
                (a + b) * 0.5
            } else {
                a * 0.5 + b * 0.5
            };
            mid / reference + (-1.)
        };
        let mut node = word(owner, 0x150) as *const u8;
        let mut height = word(owner, 0x158);
        if !node.is_null() {
            'tree: loop {
                let length: u16 = read(node.add(0x62).cast());
                let mut i = 0;
                while i < length as usize {
                    let key = word(node, 8 + i * 8);
                    if asset == key {
                        value /= 100.;
                        break 'tree;
                    }
                    if asset < key {
                        break;
                    }
                    i += 1;
                }
                if height == 0 {
                    break;
                }
                height -= 1;
                node = word(node, 0x68 + i * 8) as *const u8;
            }
        }
        if value.is_finite() {
            value = minimum(0.5, maximum(-0.5, value));
        }
        write(out, value.to_bits());
        write(out.add(1), first);
        write(out.add(2), second);
        out
    }
}
