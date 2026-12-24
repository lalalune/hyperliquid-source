//! Two parallel preparations of batch groups. Nothing here is ever run.
#![allow(dead_code)]

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

macro_rules! preparation {
    ($module:ident, $external:ident, $words:expr) => {
        pub mod $module {
            use batch::*;
            use rayon::prelude::*;

            #[repr(C)]
            pub struct State {
                pub head: [u64; $words],
                pub last: u64,
            }

            unsafe extern "Rust" {
                fn $external(state: &State, action: &Action, prior: Prior) -> Prior;
            }

            #[inline(never)]
            pub fn check(state: &State, action: &Action, prior: Prior) -> Prior {
                unsafe { $external(state, action, prior) }
            }

            #[inline(never)]
            pub fn prepare<'a>(state: &State, groups: Vec<Group<'a>>) -> Vec<Prepared<'a>> {
                groups
                    .into_par_iter()
                    .map(|(batch, rows)| {
                        assert_eq!(batch.actions.len(), rows.len());
                        let checked = batch
                            .actions
                            .par_iter()
                            .zip(rows)
                            .enumerate()
                            .map(|(index, (action, prior))| Checked { action, index, check: check(state, action, prior) })
                            .collect();
                        (batch, checked)
                    })
                    .collect()
            }
        }
    };
}

preparation!(first, check_first, 368);
preparation!(second, check_second, 734);

// Ballast: unrelated rayon users. They only decide which library functions share a codegen unit.
macro_rules! collecting {
    ($($module:ident $width:expr),*) => {$(
        pub mod $module {
            use rayon::prelude::*;
            pub fn run(values: &[u64]) -> Vec<[u32; $width]> {
                values.par_iter().map(|x| [*x as u32 ^ $width; $width]).collect()
            }
        }
    )*};
}

macro_rules! updating {
    ($($module:ident $width:expr),*) => {$(
        pub mod $module {
            use rayon::prelude::*;
            pub fn run(values: &mut [[u32; $width]]) {
                values.par_iter_mut().for_each(|x| x[0] ^= $width + x[1])
            }
        }
    )*};
}

collecting!(collect3 3, collect4 4, collect5 5, collect6 6);
updating!(update3 3, update4 4, update5 5, update6 6, update7 7);

#[no_mangle]
pub fn roots() {
    use std::hint::black_box;
    black_box(first::prepare as fn(_, _) -> _);
    black_box(second::prepare as fn(_, _) -> _);
    black_box(collect3::run as fn(_) -> _);
    black_box(collect4::run as fn(_) -> _);
    black_box(collect5::run as fn(_) -> _);
    black_box(collect6::run as fn(_) -> _);
    black_box(update3::run as fn(_));
    black_box(update4::run as fn(_));
    black_box(update5::run as fn(_));
    black_box(update6::run as fn(_));
    black_box(update7::run as fn(_));
}
