//! Fee changes of every user of a map, users without a change left out. Compile-only.
use fees::{Change, User};
use indexmap::IndexMap;
use rayon::prelude::*;
use std::collections::BTreeSet;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

/// Stand-in for the map value: 0x40 bytes, stored behind the hash, so its niche lies near its end.
pub struct Value(pub [u64; 7], pub bool);

/// Stand-in for the wider exchange state of the second copy; only a reference is passed.
pub struct State(pub u64, pub u64);

unsafe extern "Rust" {
    fn user_changes_wide(state: &State, user: &User, day: u32, volume: u64, tier: (u64, u64)) -> Vec<Change>;
}

/// External contract of 0x54c4510 (fee updates, wider exchange state).
#[inline(never)]
pub fn changes(state: &State, user: &User, day: u32, volume: u64, tier: (u64, u64)) -> Vec<Change> {
    unsafe { user_changes_wide(state, user, day, volume, tier) }
}

#[inline(never)]
pub fn collect_changes(
    map: &IndexMap<User, Value>,
    state: &State,
    day: u32,
    volume: u64,
    tier: (u64, u64),
) -> Vec<(User, Vec<Change>)> {
    let of_user = |item: (User, &Value)| changes(state, &item.0, day, volume, tier);
    let of_user = &of_user;
    map.par_iter()
        .filter_map(|(user, value)| {
            let changes = of_user((*user, value));
            (!changes.is_empty()).then_some((*user, changes))
        })
        .collect()
}

/// A second caller, so that `collect_changes` keeps a body of its own.
#[inline(never)]
pub fn counts(map: &IndexMap<User, Value>, state: &State, day: u32, volume: u64, tier: (u64, u64)) -> BTreeSet<u64> {
    collect_changes(map, state, day, volume, tier).iter().map(|row| row.1.len() as u64).collect()
}

/// Unrelated users of `rayon::join`, one module each. They only decide how rustc groups functions into
/// codegen units; no body compiled from them is compared with #115.
macro_rules! ballast {
    ($($join:ident $n:literal)*) => {
        $(pub mod $join {
            pub fn f(a: &mut Vec<u64>, b: &mut Vec<[u32; $n]>) -> (usize, usize) {
                rayon::join(
                    || {
                        a.push($n);
                        a.len()
                    },
                    || {
                        b.pop();
                        b.len()
                    },
                )
            }
        })*

        #[no_mangle]
        pub fn roots() {
            use std::hint::black_box;
            black_box(fees::push as fn(_, _));
            black_box(collect_changes as fn(_, _, _, _, _) -> _);
            black_box(counts as fn(_, _, _, _, _) -> _);
            $(black_box($join::f as fn(_, _) -> _);)*
        }
    };
}

ballast!(j3 3 j4 4 j5 5 j6 6 j7 7 j8 8 j9 9 j10 10 j11 11 j12 12 j13 13 j14 14 j15 15 j16 16);
