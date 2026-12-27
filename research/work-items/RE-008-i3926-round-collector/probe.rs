// SPDX-License-Identifier: MIT
//! Projection of an ordered map into owned address/round pairs.
#![allow(dead_code)]
#[cfg(not(test))]
mod allocator;
mod l1_map;
use l1_map::L1Map;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);
#[repr(C)]
pub struct Row {
    round: u64,
    opaque: [u64; 9],
}
pub type Output = L1Map<Address, u64>;
#[inline(never)]
pub fn brief(rows: &L1Map<Address, Row>) -> Output {
    rows.iter()
        .map(|(key, value)| (*key, value.round))
        .collect()
}
#[used]
static KEEP: fn(&L1Map<Address, Row>) -> Output = brief;
const _: () = {
    assert!(std::mem::size_of::<(Address, Row)>() == 104);
    assert!(std::mem::size_of::<(Address, u64)>() == 32);
};

#[cfg(not(test))]
fn main() {
    std::hint::black_box(brief as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn rows(n: usize, poison: u64) -> Vec<(Address, Row)> {
        (0..n)
            .map(|i| {
                let mut bytes = [0; 20];
                bytes[0] = ((i >> 8) & 255) as u8;
                bytes[19] = i as u8;
                let round = if i == 0 { u64::MAX } else { i as u64 * 37 };
                (
                    Address(bytes),
                    Row {
                        round,
                        opaque: [poison; 9],
                    },
                )
            })
            .collect()
    }
    fn check(input: &L1Map<Address, Row>, n: usize) {
        let output = brief(input);
        let got: Vec<_> = output
            .iter()
            .map(|(address, round)| (address.0, *round))
            .collect();
        let expected: Vec<_> = rows(n, 0)
            .into_iter()
            .map(|(k, v)| (k.0, v.round))
            .collect();
        assert_eq!(got, expected);
    }
    #[test]
    fn empty_and_single() {
        for n in 0..=1 {
            check(&L1Map::Small(rows(n, 99).into()), n);
            check(&L1Map::Large(rows(n, 88).into_iter().collect()), n);
        }
    }
    #[test]
    fn wrapped_ring() {
        let mut q = VecDeque::with_capacity(64);
        q.extend(rows(64, 7));
        q.rotate_left(23);
        for (slot, row) in q.iter_mut().zip(rows(64, 0xdead)) {
            *slot = row;
        }
        assert!(!q.as_slices().1.is_empty());
        check(&L1Map::Small(q), 64);
    }
    #[test]
    fn multi_level_tree() {
        for n in [11, 12, 64, 65, 257, 1024] {
            let tree = L1Map::Large(rows(n, u64::MAX).into_iter().rev().collect());
            check(&tree, n);
        }
    }
    #[test]
    fn round_and_last_key_byte() {
        let mut q = rows(2, 44);
        q[1].0 .0[19] = 254;
        q[1].1.round = 0xa123456789abcdef;
        let output = brief(&L1Map::Small(q.into()));
        let values: Vec<_> = output.iter().map(|(k, v)| (k.0[19], *v)).collect();
        assert_eq!(values, [(0, u64::MAX), (254, 0xa123456789abcdef)]);
    }
}
