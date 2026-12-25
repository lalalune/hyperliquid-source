use super::*;
use std::collections::{BTreeMap, VecDeque};

const UNIT: u64 = 100_000_000_000_000;
type Data = [u64; 22];
fn row(a: u64, b: u64) -> Data {
    let mut data = [99; 22];
    data[11] = a;
    data[15] = b;
    data
}

fn check(tokens: L1Map<usize, Data>, key: usize, amounts: [u64; 2], want: [Option<u64>; 2]) {
    let s = State {
        header: [42; 11],
        tokens,
    };
    let k = Cell::new(key);
    let parts = halves([13, amounts[0], 29, amounts[1]], Keys(&s, &k, &999));
    for (Part(tag, base, q), (original, expected)) in
        parts.into_iter().zip([13, 29].into_iter().zip(want))
    {
        assert_eq!(tag, u64::from(expected.is_some()));
        assert_eq!(base, original);
        if let Some(value) = expected {
            // Only the hit path sets tag=1, and that path initializes q.
            assert_eq!(unsafe { q.assume_init() }, value);
        }
    }
}
#[test]
fn layout() {
    assert_eq!(std::mem::offset_of!(State, tokens), 0x58);
    assert_eq!(size_of::<(usize, Data)>(), 0xb8);
    assert_eq!(size_of::<[Part; 2]>(), 48);
}
#[test]
fn empty() {
    check(L1Map::default(), 7, [3, 4], [None, None]);
    check(L1Map::Large(BTreeMap::new()), 7, [3, 4], [None, None]);
}
#[test]
fn wrapped() {
    let mut q = VecDeque::with_capacity(4);
    for i in 0..q.capacity() {
        q.push_back((i, row(1, 1)));
    }
    q.pop_front();
    q.push_back((9999, row(UNIT / 2, UNIT * 2)));
    assert!(!q.as_slices().1.is_empty());
    check(L1Map::Small(q), 9999, [5, 7], [Some(2), Some(14)]);
}
#[test]
fn tree() {
    let t: BTreeMap<_, _> = (0..240)
        .map(|i| (2 * i, row(i as u64 * UNIT, UNIT - 1)))
        .collect();
    check(L1Map::Large(t.clone()), 229, [5, 8], [None, None]);
    check(L1Map::Large(t), 230, [5, 8], [Some(575), Some(7)]);
}
#[test]
fn exact_threshold() {
    // 2^63 * (2 * UNIT) is exactly 2^64 * UNIT.
    check(
        L1Map::Small([(1, row(2 * UNIT, 2 * UNIT))].into()),
        1,
        [1 << 63, (1 << 63) - 1],
        [None, Some(u64::MAX - 1)],
    );
}
#[test]
fn maximum() {
    check(
        L1Map::Small([(1, row(UNIT, u64::MAX))].into()),
        1,
        [u64::MAX; 2],
        [Some(u64::MAX), None],
    );
}
#[test]
fn zero_is_present() {
    check(
        L1Map::Small([(3, row(0, u64::MAX))].into()),
        3,
        [u64::MAX, 0],
        [Some(0), Some(0)],
    );
}
