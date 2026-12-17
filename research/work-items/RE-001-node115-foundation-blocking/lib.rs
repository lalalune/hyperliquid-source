include!("../../../src/node115-base/src/blocking.rs");

use std::hint::black_box;
use tokio::task::block_in_place;

// Stand-ins for work on opaque captures. Keep the work bodies out of the
// dispatch windows. The return aggregates here only model indirect returns.
#[inline(never)]
pub fn perform(v: [&u64; 3], mode: u32) -> [u64; 7] {
    run_maybe_blocking(move || execute(v), mode, |work| block_in_place(work))
}

#[inline(never)]
fn execute(v: [&u64; 3]) -> [u64; 7] {
    black_box([*v[0] + *v[1] + *v[2]; 7])
}

#[inline(never)]
pub fn small(v: &&u64, mode: u32) -> [u64; 7] {
    run_maybe_blocking(move || compute(v, None), mode, |work| block_in_place(work))
}

#[inline(never)]
fn compute(v: &u64, p: Option<&str>) -> [u64; 7] {
    [*v + p.map_or(0, |s| s.len() as u64); 7]
}

pub mod borrowed {
    use super::*;

    #[inline(never)]
    pub fn pair(v: &&u64, span: &&[u8], mode: u32) -> [u64; 7] {
        run_maybe_blocking(move || apply(v, span), mode, |work| block_in_place(work))
    }

    #[inline(never)]
    fn apply(v: &u64, span: &[u8]) -> [u64; 7] {
        black_box([*black_box(v) + u64::from(span[0]); 7])
    }
}

// Multiple instantiations affect which generic Tokio routines ThinLTO
// imports. Keep separate return widths as code generation controls.
macro_rules! capture {
    ($module:ident, $size:literal) => {
        pub mod $module {
            use super::*;

            #[inline(never)]
            pub fn more(v: [&u64; 3], mode: u32) -> [u64; $size] {
                run_maybe_blocking(move || additional(v), mode, |work| block_in_place(work))
            }

            #[inline(never)]
            fn additional(v: [&u64; 3]) -> [u64; $size] {
                black_box([*v[0] + *v[1] + *v[2]; $size])
            }
        }
    };
}

capture!(pack1, 8);
capture!(pack2, 9);
capture!(pack3, 10);
capture!(pack4, 11);

#[inline(never)]
pub fn retain() {
    black_box(perform as fn(_, _) -> _);
    black_box(small as fn(_, _) -> _);
    black_box(compute as fn(_, _) -> _);
    black_box(borrowed::pair as fn(_, _, _) -> _);
    black_box(pack1::more as fn(_, _) -> _);
    black_box(pack2::more as fn(_, _) -> _);
    black_box(pack3::more as fn(_, _) -> _);
    black_box(pack4::more as fn(_, _) -> _);
}

#[cfg(test)]
mod tests;
