//! Two parallel checks of the actions of a batch. Nothing here is ever run.
#![allow(dead_code)]

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

macro_rules! sorting {
    ($($name:ident $a:ident $b:ident),*) => {
        $(pub fn $name(rows: &mut Vec<($a, $b)>) -> usize {
            rows.sort();
            rows.len()
        })*
        pub fn others() {
            $(std::hint::black_box($name as fn(_) -> _);)*
        }
    };
}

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

            #[derive(Clone, Copy)]
            pub struct Context<'a>(&'a State);

            unsafe extern "Rust" {
                fn $external(action: &Action, state: &State, user: (u64, u64, u32)) -> Check;
            }

            /// Stand-in for the real check. It only reads the user, which is what the caller's code depends on.
            #[inline(never)]
            pub fn check(action: &Action, context: Context<'_>, user: User) -> Check {
                let word = |i: usize| {
                    user[i] as u64 | (user[i + 1] as u64) << 8 | (user[i + 2] as u64) << 16 | (user[i + 3] as u64) << 24
                };
                let user = (word(0) | word(4) << 32, word(8) | word(12) << 32, word(16) as u32);
                unsafe { $external(action, context.0, user) }
            }

            #[inline(never)]
            pub fn prepare<'a>(context: Context<'_>, groups: Vec<Group<'a>>) -> Vec<Prepared<'a>> {
                groups
                    .into_par_iter()
                    .map(|(batch, rows)| {
                        assert_eq!(batch.actions.len(), rows.len());
                        let checked = batch
                            .actions
                            .par_iter()
                            .zip(rows)
                            .enumerate()
                            .map(|(index, (action, prior))| {
                                let check = match prior {
                                    Ok(user) => check(action, context, user),
                                    Err(status) => Err(status),
                                };
                                Checked { action, outcome: Outcome { index, check } }
                            })
                            .collect();
                        (batch, checked)
                    })
                    .collect()
            }

            // Ballast: other code of this module. It only decides which codegen unit the module gets.
            sorting!(sort0 u8 u8, sort1 u16 u8, sort2 u32 u8, sort3 u64 u8, sort4 u8 u16, sort5 u16 u16,
                     sort6 u32 u16, sort7 u64 u16, sort8 u8 u32);
        }
    };
}

preparation!(first, check_first, 368);
preparation!(second, check_second, 734);

// Ballast: unrelated users of rayon's zip.
macro_rules! zipping {
    ($($module:ident $width:expr),*) => {$(
        pub mod $module {
            use rayon::prelude::*;
            pub fn run(values: &[u64], rows: &mut [[u32; $width]]) {
                values.par_iter().zip(rows).for_each(|(x, row)| row[1] ^= $width + *x as u32)
            }
        }
    )*};
}

zipping!(zip3 3, zip4 4, zip5 5, zip6 6, zip7 7);

#[no_mangle]
pub fn roots() {
    use std::hint::black_box;
    black_box(first::prepare as fn(_, _) -> _);
    black_box(second::prepare as fn(_, _) -> _);
    first::others();
    second::others();
    black_box(zip3::run as fn(_, _));
    black_box(zip4::run as fn(_, _));
    black_box(zip5::run as fn(_, _));
    black_box(zip6::run as fn(_, _));
    black_box(zip7::run as fn(_, _));
}
