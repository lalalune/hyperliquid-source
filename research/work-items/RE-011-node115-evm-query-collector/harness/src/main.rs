// MIT. Node #115 0x23759e0: `Vec::from_iter` behind `[a, b].into_iter().collect::<Option<Vec<_>>>()`.
// Compiled and compared, never run: every `_rjem_*` symbol stays undefined.
mod jem_shim;

use std::hint::black_box;

#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

pub type Word = [u64; 4];

#[inline(never)]
fn word(i: u64) -> Option<Word> {
    if black_box(i) == 3 {
        None
    } else {
        Some([black_box(i); 4])
    }
}

/// Eight callers make their codegen unit larger than the `Vec` and `RawVec` units, so rustc merges those two. The
/// loop of the collector and the growth function are then in one unit, which gives the node's code.
macro_rules! callers {
    ($($name:ident $n:literal),*) => {
        $(#[inline(never)]
        fn $name(rows: [Option<Word>; 2], n: u64) -> Option<Vec<Word>> {
            if n == $n {
                return None;
            }
            rows.into_iter().collect()
        })*
        fn main() {
            $(black_box($name([word(1), word(2)], word(3).map_or(0, |w| w[0])).map(|v| v.len()));)*
            black_box(other_width as fn(&mut Vec<u16>, &mut dyn Iterator<Item = u16>));
        }
    };
}
callers!(q0 0, q1 1, q2 2, q3 3, q4 4, q5 5, q6 6, q7 7);

/// A second element size, so that LLVM keeps the size and alignment arguments of the growth function.
#[inline(never)]
fn other_width(v: &mut Vec<u16>, items: &mut dyn Iterator<Item = u16>) {
    v.extend(items);
}
