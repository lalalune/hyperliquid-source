//! Open-order row lookups, #115 `0x2a8a770` and `0x2a8a600`: a user's row, or the
//! shared empty row built by `0x3d1e770`. The lookups differ only in `GAP`.
#![forbid(unsafe_code)]
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use std::num::NonZeroI32;
use std::sync::LazyLock;

/// Hashes its bytes without a length prefix.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

/// Twelve-byte date and time. `date` uses chrono's packed year, day and flags,
/// which are never zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp {
    date: NonZeroI32,
    seconds: u32,
    nanos: u32,
}

/// 1970-01-01T00:00:00.
const EPOCH: Timestamp = Timestamp {
    date: NonZeroI32::new(1970 << 13 | 1 << 4 | 0xa).unwrap(),
    seconds: 0,
    nanos: 0,
};

/// The lookups read none of these fields. `0x3d1e770` gives the defaults, and its
/// store order follows this declaration order. rustc places `count` at +0x20,
/// `time` at +0x30 and the three bytes at +0x3c.
#[allow(dead_code)]
pub struct OpenOrders {
    before: [u64; 4],
    pub time: Timestamp,
    choice: Option<bool>,
    flag: bool,
    byte: u8,
    pub count: u64,
    after: u64,
}

impl Default for OpenOrders {
    fn default() -> Self {
        Self {
            before: [0; 4],
            time: EPOCH,
            choice: None,
            flag: false,
            byte: 0,
            count: 0,
            after: 0,
        }
    }
}

pub static EMPTY_COUNT: LazyLock<OpenOrders> = LazyLock::new(OpenOrders::default);

#[repr(C)]
pub struct OrderState<const GAP: usize> {
    before: [u64; GAP],
    pub open: IndexMap<Address, OpenOrders>,
}

#[inline(always)]
fn row<'a, const GAP: usize>(state: &'a OrderState<GAP>, user: &Address) -> &'a OpenOrders {
    state.open.get(user).unwrap_or(&EMPTY_COUNT)
}

/// Index map at +0x968.
#[inline(never)]
pub fn row_compact<'a>(state: &'a OrderState<301>, user: &Address) -> &'a OpenOrders {
    row(state, user)
}

/// Index map at +0x14d8.
#[inline(never)]
pub fn row_extended<'a>(state: &'a OrderState<667>, user: &Address) -> &'a OpenOrders {
    row(state, user)
}

/// A second user of the map keeps its hash and find bodies out of line. This is
/// a build condition, not a reconstructed function.
pub fn remove(map: &mut IndexMap<Address, OpenOrders>, user: &Address) -> bool {
    map.swap_remove(user).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(offset_of!(OrderState<301>, open), 0x968);
        assert_eq!(offset_of!(OrderState<667>, open), 0x14d8);
        assert_eq!(size_of::<IndexMap<Address, OpenOrders>>(), 72);
        assert_eq!((size_of::<OpenOrders>(), offset_of!(OpenOrders, count)), (0x40, 0x20));
        assert_eq!((offset_of!(OpenOrders, time), offset_of!(OpenOrders, choice)), (0x30, 0x3d));
        assert_eq!(EPOCH.date.get(), 0xf6401a);
    }

    fn cases<const GAP: usize>(find: for<'a> fn(&'a OrderState<GAP>, &Address) -> &'a OpenOrders) {
        let user = |i: u8| Address(std::array::from_fn(|j| if j == 19 { i } else { 7 }));
        for len in [0, 1, 2, 40] {
            let row = |i| OpenOrders { count: 100 + i as u64, ..Default::default() };
            let open = (0..len).map(|i| (user(i), row(i))).collect();
            let mut state = OrderState::<GAP> { before: [0; GAP], open };
            for i in 0..len {
                assert_eq!(find(&state, &user(i)).count, 100 + i as u64);
            }
            let missing = find(&state, &user(200));
            assert!(std::ptr::eq(missing, &*EMPTY_COUNT));
            assert_eq!((missing.count, missing.time), (0, EPOCH));
            assert_eq!(remove(&mut state.open, &user(0)), len > 0);
            assert_eq!(find(&state, &user(0)).count, 0);
        }
    }

    #[test]
    fn empty_single_and_larger_maps() {
        cases(row_compact);
        cases(row_extended);
    }
}
