//! Parallel collection of funding marks: skip listed assets, price the rest. Compile-only.
#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

macro_rules! collector {
    ($module:ident, $mark:ident) => {
        pub mod $module {
            use px::{quote, $mark as Mark, Books, Ctx, Oracle, Params};
            use rayon::prelude::*;
            use std::collections::BTreeSet;

            #[repr(C)]
            #[derive(Clone, Copy)]
            pub struct Inputs<'a> {
                pub skip: &'a BTreeSet<u64>,
                pub books: &'a Books,
                pub ctx: &'a Ctx,
                pub oracle: &'a Oracle,
                pub p: &'a Params,
            }

            pub fn pick<'a>(inputs: Inputs<'a>) -> impl Fn(u64) -> Option<(u64, Mark)> + Sync + Send + 'a {
                move |asset| {
                    let args = &inputs;
                    if args.skip.contains(&asset) {
                        return None;
                    }
                    let book = px::book_for_asset(args.books, asset);
                    let px = args.oracle.px(asset);
                    Some((
                        asset,
                        quote(args.ctx, asset, px, book, args.p)
                            .map_or_else(|| Mark::Oracle(px), |q| Mark::Computed(q.px)),
                    ))
                }
            }

            /// Two call sites, so that the collector keeps a body of its own.
            #[inline(never)]
            pub fn marks(ids: Vec<u64>, more: Vec<u64>, inputs: Inputs<'_>) -> [Vec<(u64, Mark)>; 2] {
                [
                    ids.into_par_iter().filter_map(pick(inputs)).collect(),
                    more.into_par_iter().filter_map(pick(inputs)).collect(),
                ]
            }
        }
    };
}

collector!(first, MarkA);
collector!(second, MarkB);

/// Unrelated users of `rayon::join` and of vector growth. They only decide how rustc groups generic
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

    pub fn extend(v: &mut Vec<[u32; 5]>, x: &[[u32; 5]]) {
        v.extend_from_slice(x)
    }
}

#[no_mangle]
pub fn roots() {
    use std::hint::black_box;
    black_box(px::push_a as fn(_, _));
    black_box(px::push_b as fn(_, _));
    black_box(ballast::extend as fn(_, _));
    black_box(first::marks as fn(_, _, _) -> _);
    black_box(second::marks as fn(_, _, _) -> _);
    macro_rules! joins { ($($n:literal)*) => { $(black_box(ballast::join::<$n> as fn(_, _) -> _);)* } }
    joins!(3 4 5 6 7 8 9 10 11 12 13 14 15);
}
