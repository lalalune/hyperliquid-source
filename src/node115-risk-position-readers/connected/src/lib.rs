//! Connected user lookup for Linux x86-64 #115, RE-007 #3916.
//! The original comparison binary and its source manifest stay reproducible.
#![forbid(unsafe_code)]

#[path = "../../main.rs"]
mod model;
use indexmap::IndexMap;
pub use model::{position, SmallMap, UserState};
use position::Position;
use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct User<const N: usize = 20>(pub [u8; N]);

impl<const N: usize> Hash for User<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

#[repr(C)]
pub struct Clearinghouse {
    pub prefix: [u8; 96],
    pub users: IndexMap<User, UserState>,
}

// #115 0x64fda80 points to 0x44e9f40 before first use. The reader
// dispatches on capacity, so an empty tree would take a different path.
#[inline(never)]
fn empty_user_state() -> UserState {
    // Keep the trailing words opaque. The constructor writes only the
    // low u32 at +0x70. Zero the remaining four bytes for our u64 model.
    let mut rest = [0; 11];
    rest[2] = 8; // +0x30 in UserState
    rest[9] = 0xf6401a; // +0x68
    UserState {
        positions: SmallMap::Small(VecDeque::new()),
        rest,
    }
}

static EMPTY: LazyLock<UserState> = LazyLock::new(empty_user_state);

#[inline(always)]
fn ring_search(ring: &VecDeque<(usize, Position)>, asset: &usize) -> Result<usize, usize> {
    ring.binary_search_by(|(key, _)| key.cmp(asset))
}

impl Clearinghouse {
    #[inline(always)]
    fn position(account: &UserState, asset: usize) -> Option<&Position> {
        match &account.positions {
            SmallMap::Small(ring) => ring_search(ring, &asset)
                .ok()
                .and_then(|i| ring.get(i))
                .map(|(_, position)| position),
            SmallMap::Large(tree) => tree.get(&asset),
        }
    }

    #[inline(never)]
    pub fn user_szi(&self, user: &User, asset: usize) -> i64 {
        Self::position(self.users.get(user).unwrap_or(&EMPTY), asset).map_or(0, |p| p.szi)
    }

    #[inline(never)]
    pub fn user_position_f30(&self, asset: usize, user: &User) -> Option<u64> {
        Self::position(self.users.get(user).unwrap_or(&EMPTY), asset).map(|p| p.f30)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use position::Leverage;
    use std::mem::{offset_of, size_of};

    fn row(szi: i64, f30: u64) -> Position {
        Position {
            leverage: Leverage::Cross(1),
            szi,
            f18: [0; 3],
            f30,
            f38: 0,
        }
    }

    #[test]
    fn missing_user_uses_unallocated_ring() {
        let SmallMap::Small(ring) = &EMPTY.positions else {
            panic!("missing user selected the tree path");
        };
        assert_eq!(ring.capacity(), 0);
        assert_eq!(offset_of!(UserState, rest), 0x20);
        assert_eq!(EMPTY.rest[..10], [0, 0, 8, 0, 0, 0, 0, 0, 0, 0xf6401a]);
        assert_eq!(EMPTY.rest[10] as u32, 0);
        for asset in [0, usize::MAX] {
            assert_eq!(ring_search(ring, &asset), Err(0));
            assert!(Clearinghouse::position(&EMPTY, asset).is_none());
        }
    }

    #[test]
    fn lookup_boundaries() {
        assert_eq!(offset_of!(Clearinghouse, users), 0x60);
        assert_eq!(size_of::<UserState>(), 120);
        assert_eq!(size_of::<(usize, Position)>(), 72);
        assert_eq!(offset_of!(Position, szi), 0x10);
        assert_eq!(offset_of!(Position, f30), 0x30);
        let mut ch = Clearinghouse {
            prefix: [0; 96],
            users: IndexMap::new(),
        };
        let a = User([0; 20]);
        let mut b = a;
        b.0[19] = 1;
        let mut absent = a;
        absent.0[0] = 1;
        let check = |c: &Clearinghouse, key, asset, size, word| {
            assert_eq!(c.user_szi(&key, asset), size);
            assert_eq!(c.user_position_f30(asset, &key), word);
        };
        check(&ch, a, 0, 0, None);
        let mut ring = VecDeque::with_capacity(3);
        ring.extend([(0, row(1, 1)), (0, row(i64::MIN, 0)), (2, row(-7, 9))]);
        ring.pop_front();
        ring.push_back((usize::MAX, row(5, u64::MAX)));
        assert!(!ring.as_slices().1.is_empty());
        ch.users.insert(
            a,
            UserState {
                positions: SmallMap::Small(ring),
                rest: [0; 11],
            },
        );
        check(&ch, b, 0, 0, None);
        check(&ch, absent, 0, 0, None);
        check(&ch, a, 0, i64::MIN, Some(0));
        check(&ch, a, 1, 0, None);
        check(&ch, a, usize::MAX, 5, Some(u64::MAX));
        let tree = (0..32)
            .map(|i| (i, row(i as i64, 100 + i as u64)))
            .collect();
        ch.users.insert(
            b,
            UserState {
                positions: SmallMap::Large(tree),
                rest: [0; 11],
            },
        );
        check(&ch, b, 0, 0, Some(100));
        check(&ch, b, 31, 31, Some(131));
        check(&ch, b, 32, 0, None);
        check(&ch, a, 2, -7, Some(9));
        check(&ch, absent, 2, 0, None);
    }
}
