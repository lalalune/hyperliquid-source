#![allow(dead_code)]
//! Stand-in l1 crate (MIT, issues 3920 and 3919).
pub mod l1map;
pub use l1map::L1Map;
use std::collections::BTreeMap;

pub use exchange::*;

/// Other users of the BTreeMap u64 to Move IntoIter (scaffolding), so dying_next is shared as in node 115.
#[cfg(not(no_sinks))]
pub mod sinks {
    use super::*;
    pub fn keys_sum(m: BTreeMap<u64, Move>) -> u64 { m.into_iter().map(|(k, _)| k).sum() }
    pub fn first_w(m: BTreeMap<u64, Move>) -> u64 { m.into_iter().map(|(_, v)| v.w[0]).fold(0, u64::wrapping_add) }
    pub fn count_big(m: BTreeMap<u64, Move>, t: u64) -> usize { m.into_iter().filter(|(k, _)| *k > t).count() }
}

pub mod exchange {
    use super::*;
    pub type User = [u8; 20];
    pub const SENTINEL: User = [0xbb; 20];

    #[derive(Clone, Copy, Debug)]
    #[repr(u8)]
    pub enum E { E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16 }

    #[derive(Clone)]
    pub struct UserState { pub tail: [u64; 3], pub moves: L1Map<u64, Move> }
    pub static NOBODY: UserState = UserState { tail: [0; 3], moves: L1Map::Large(BTreeMap::new()) };
    pub struct Bole { pub w: [i64; 6] }

    /// Local value type of the moved map (40-byte pairs with the u64 key).
    #[derive(Clone)]
    pub struct Move { pub w: [u64; 4] }

    #[repr(C)]
    pub struct Base {
        pub pad0: [u8; 0x90],
        pub meta: [u64; 4],
        pub pad1: [u8; 0x670 - 0xb0],
        pub users: Users,
        pub pad2: [u8; 0x6c8 - 0x670 - 24],
        pub tiers: [u64; 4],
    }

    pub struct Users(pub Vec<UserState>);

    impl Users {
        #[inline(never)]
        pub fn get(&self, mut user: User) -> &UserState {
            std::hint::black_box(&mut user);
            self.0.get(user[0] as usize).unwrap_or(&NOBODY)
        }
    }

    #[inline(never)]
    pub fn net_balance(b: &Bole, user: &User) -> i64 {
        #[cfg(not(nounwind))]
        let i = std::hint::black_box(user[1]) as usize;
        #[cfg(nounwind)]
        let i = (std::hint::black_box(user[1]) % 6) as usize;
        std::hint::black_box(b.w[i])
    }

    #[inline(never)]
    pub(crate) fn bole_value(u: &UserState, tiers: &[u64; 4], meta: &[u64; 4], flag: bool) -> Result<Bole, E> {
        let x = std::hint::black_box(u.tail[0].wrapping_add(tiers[0]).wrapping_add(meta[0]) ^ flag as u64);
        #[cfg(not(nounwind))]
        if x == 7 { panic!("stub") }
        if x == 3 { Err(E::E3) } else { Ok(Bole { w: [x as i64; 6] }) }
    }

    /// Other users of BTreeMap<User, ()>::insert (scaffolding), so the insert has several callers as in node 115.
    pub mod users_sets {
        use super::*;
        pub fn add_all(set: &mut BTreeMap<User, ()>, us: &[User]) {
            for u in us {
                set.insert(*u, ());
            }
        }
        pub fn add_one(set: &mut BTreeMap<User, ()>, u: User) -> bool {
            set.insert(u, ()).is_none()
        }
        pub fn swap_one(set: &mut BTreeMap<User, ()>, u: User) -> Option<()> {
            set.insert(u, ())
        }
    }

    pub trait Exchange {
        fn base(&self) -> &Base;
        fn negative(&mut self) -> &mut BTreeMap<User, ()>;
    }

    #[repr(C)]
    pub struct StA { pub base: Base, pub pad: [u8; 0x16e8 - 0x6e8], pub negative: BTreeMap<User, ()> }
    #[repr(C)]
    pub struct StB { pub base: Base, pub pad: [u8; 0xb78 - 0x6e8], pub negative: BTreeMap<User, ()> }

    impl Exchange for StA {
        fn base(&self) -> &Base { &self.base }
        fn negative(&mut self) -> &mut BTreeMap<User, ()> { &mut self.negative }
    }
    impl Exchange for StB {
        fn base(&self) -> &Base { &self.base }
        fn negative(&mut self) -> &mut BTreeMap<User, ()> { &mut self.negative }
    }

    /// Bole value of a user state and the user's net balance on it (shared by mark_negative and snapshot).
    fn net_of(b: &Base, state: &UserState, user: &User) -> Result<i64, E> {
        let bole = bole_value(state, &b.tiers, &b.meta, false)?;
        Ok(net_balance(&bole, user))
    }

    fn mark_negative<X: Exchange>(st: &mut X, user: User, _moves: L1Map<u64, Move>, limit: i64) -> Result<(), E> {
        let b = st.base();
        let state = b.users.get(user);
        #[cfg(not(inline_net))]
        let net = net_of(b, state, &user)?;
        #[cfg(inline_net)]
        let net = {
            let bole = bole_value(state, &b.tiers, &b.meta, false)?;
            net_balance(&bole, &user)
        };
        #[cfg(not(and_sentinel))]
        if net < 0 && net < limit {
            if user == SENTINEL {
                return Ok(());
            }
            st.negative().insert(user, ());
        }
        #[cfg(and_sentinel)]
        if net < 0 && net < limit && user != SENTINEL {
            st.negative().insert(user, ());
        }
        Ok(())
    }

    fn snapshot<X: Exchange>(st: &X, user: &User) -> Result<(UserState, i64), E> {
        let b = st.base();
        let s = b.users.get(*user);
        #[cfg(not(derive_clone))]
        let state = {
            let tail = s.tail;
            let moves = s.moves.clone();
            UserState { tail, moves }
        };
        #[cfg(derive_clone)]
        let state = s.clone();
        let net = net_of(b, &state, user)?;
        Ok((state, net))
    }

    pub fn mark_a(st: &mut StA, user: &User, m: L1Map<u64, Move>, n: L1Map<u64, Move>, o: L1Map<u64, Move>) -> Result<(), E> {
        std::hint::black_box(bole_value as fn(&UserState, &[u64; 4], &[u64; 4], bool) -> Result<Bole, E>);
        let (s0, _) = snapshot(st, &SENTINEL)?;
        mark_negative(st, *user, s0.moves, 1)?;
        drop(m);
        let (s1, _) = snapshot(st, &SENTINEL)?;
        mark_negative(st, SENTINEL, s1.moves, 2)?;
        drop(n);
        let (s2, _) = snapshot(st, user)?;
        drop(s2);
        mark_negative(st, *user, o, -5)
    }
    pub fn mark_b(st: &mut StB, user: &User, m: L1Map<u64, Move>, n: L1Map<u64, Move>, o: L1Map<u64, Move>) -> Result<(), E> {
        let (s0, _) = snapshot(st, &SENTINEL)?;
        mark_negative(st, *user, s0.moves, 1)?;
        drop(m);
        let (s1, _) = snapshot(st, &SENTINEL)?;
        mark_negative(st, SENTINEL, s1.moves, 2)?;
        drop(n);
        let (s2, _) = snapshot(st, user)?;
        drop(s2);
        mark_negative(st, *user, o, -5)
    }
}
