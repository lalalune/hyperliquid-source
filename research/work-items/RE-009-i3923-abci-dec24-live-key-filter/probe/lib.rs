//! Keys of a map that a sweep must keep, selected in parallel. Compile-only.
#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

macro_rules! live_keys {
    ($module:ident, $user:ident, $kept_at:literal) => {
        pub mod $module {
            use ids::$user as User;
            use indexmap::{IndexMap, IndexSet};
            use rayon::prelude::*;

            /// Stand-in for the map value: only its size is observed (rows of 0x60 bytes, key at 0x48).
            pub struct Slot {
                pub body: [u64; 8],
            }

            pub struct Kept(pub IndexMap<User, u64>);

            impl Kept {
                #[inline]
                pub fn has(&self, user: User) -> bool {
                    let map = &self.0;
                    let key = user;
                    map.get(&key).is_some()
                }
            }

            #[repr(C)]
            pub struct State {
                pub head: [u64; $kept_at / 8],
                pub kept: Kept,
            }

            unsafe extern "Rust" {
                #[link_name = concat!(stringify!($module), "_account_value")]
                fn account_value(state: &State, class: u8, user: &User) -> u64;
            }

            /// External contract: value of one of five account classes.
            #[inline(never)]
            pub fn value(state: &State, class: u8, user: &User) -> u64 {
                unsafe { account_value(state, class, user) }
            }

            /// A key goes only if it is due in this round, has no value in any class and is not listed.
            #[inline]
            pub fn keep(round: &u64, state: &State, user: &User) -> bool {
                let tail = u64::from_le_bytes(user.0[12..20].try_into().unwrap());
                tail % 40 != *round
                    || [0u8, 1, 2, 3, 4].iter().any(|class| value(state, *class, user) != 0)
                    || state.kept.has(*user)
            }

            pub fn collect<F: Fn(&User) -> bool + Sync + Send>(map: &IndexMap<User, Slot>, f: F) -> IndexSet<User> {
                map.par_keys().filter(|user| f(user)).copied().collect()
            }

            #[inline(never)]
            pub fn sweep(map: &IndexMap<User, Slot>, round: u64, state: &State) -> IndexSet<User> {
                collect(map, |user| keep(&round, state, user))
            }
        }
    };
}

live_keys!(first, UserA, 0x47c8);
live_keys!(second, UserB, 0x3c58);

/// Unrelated users of `rayon::join` and of slice sorting. They only decide how rustc groups generic
/// functions into codegen units; no body compiled from them is compared with #115.
pub mod ballast {
    pub fn join<const N: usize>(a: &mut Vec<u64>, b: &mut Vec<[u32; N]>) -> (usize, usize) {
        rayon::join(
            || {
                a.push(N as u64);
                a.len()
            },
            || {
                b.pop();
                b.len()
            },
        )
    }

    pub fn sort(v: &mut Vec<u8>) -> usize {
        v.sort();
        v.len()
    }
}

#[no_mangle]
pub fn roots() {
    use std::hint::black_box;
    black_box(ids::push_a as fn(_, _));
    black_box(ids::push_b as fn(_, _));
    black_box(first::sweep as fn(_, _, _) -> _);
    black_box(second::sweep as fn(_, _, _) -> _);
    black_box(ballast::sort as fn(_) -> _);
    macro_rules! joins { ($($n:literal)*) => { $(black_box(ballast::join::<$n> as fn(_, _) -> _);)* } }
    joins!(3 4 5 6 7 8 9 10 11);
}
