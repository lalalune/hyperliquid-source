//! Parallel projection of map entries to rows, absent projections dropped. Compile-only.
use indexmap::IndexMap;
use rayon::prelude::*;
use rows::{Data, Row, User};
use std::collections::BTreeSet;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

/// Stand-in for the map value: size 0x78, stored first in the bucket.
pub struct Value(pub Vec<u8>, pub [u64; 12]);

pub struct State(pub u64);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Mark(pub [u32; 3]);

#[repr(C, u32)]
pub enum When {
    Now,
    At(Mark),
}

unsafe extern "Rust" {
    fn project_row(user: &User, state: &State, when: &When, value: Option<&Value>) -> Option<Data>;
}

/// External contract of 0x4d53a50.
#[inline(never)]
pub fn project(user: &User, state: &State, when: When, value: Option<&Value>) -> Option<Data> {
    unsafe { project_row(user, state, &when, value) }
}

#[inline(never)]
pub fn collect_rows(map: &IndexMap<User, Value>, context: &(&Mark, &State)) -> Vec<Row> {
    map.par_iter()
        .filter_map(move |(&user, value)| {
            let (mark, state) = *context;
            // The scratch key and the time live only for this call; #115 stores the final key in that order.
            let data = {
                let key = user;
                let when = When::At(*mark);
                project(&key, state, when, Some(value))
            };
            if data.is_none() {
                return None;
            }
            Some(match data {
                Some(data) => Row(user, data),
                None => unreachable!(),
            })
        })
        .collect()
}

/// A second caller, so that `collect_rows` keeps a body of its own.
#[inline(never)]
pub fn sums(map: &IndexMap<User, Value>, context: &(&Mark, &State)) -> BTreeSet<u64> {
    collect_rows(map, context).iter().map(|row| row.1.1[0]).collect()
}

/// Unrelated users of `rayon::join` and of slice sorting, one module each. They only decide how rustc groups
/// functions into codegen units; no body compiled from them is compared with #115.
macro_rules! ballast {
    ($($join:ident $n:literal)*; $($sort:ident $t:ty)*) => {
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
        $(pub mod $sort {
            pub fn f(v: &mut Vec<$t>) -> usize {
                v.sort();
                v.len()
            }
        })*

        #[no_mangle]
        pub fn roots() {
            use std::hint::black_box;
            black_box(rows::push as fn(_, _));
            black_box(collect_rows as fn(_, _) -> _);
            black_box(sums as fn(_, _) -> _);
            $(black_box($join::f as fn(_, _) -> _);)*
            $(black_box($sort::f as fn(_) -> _);)*
        }
    };
}

ballast!(
    j3 3 j4 4 j5 5 j6 6 j7 7 j8 8 j9 9 j10 10 j11 11 j12 12 j13 13 j14 14 j15 15 j16 16 j17 17 j18 18 j19 19 j20 20;
    s8 u8 s16 u16 s32 u32
);
