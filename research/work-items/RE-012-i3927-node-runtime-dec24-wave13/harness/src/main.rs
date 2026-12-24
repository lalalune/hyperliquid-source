//! Clean-room model for the RE-012 dec24 wave 13 window of node #115 (issue #3927).
//! Compiled and compared only; the program is never run. Type and function names are ours.
use rayon::prelude::*;
use std::hint::black_box;

mod jem_shim;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// Stand-in for one input row; its size is not visible in the window.
pub struct Action(pub [u64; 12]);

/// The rows come first. The other fields are not read here.
#[repr(C)]
pub struct Bundle {
    pub actions: Vec<Action>,
    pub rest: [u64; 9],
}

/// Stand-in for one 24-byte output row that has drop code.
pub struct Row(pub [u64; 3]);

impl Drop for Row {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
        if black_box(false) {
            panic!()
        }
    }
}

#[inline(never)]
fn convert(action: &Action, flag: u8) -> Row {
    black_box((action, flag));
    Row(black_box([0; 3]))
}

/// The output rows together with the bundle they were made from.
#[repr(C)]
pub struct Converted<'a> {
    pub rows: Vec<Row>,
    pub bundle: &'a Bundle,
}

/// `install` becomes the window: `Registry::in_worker` with this closure inlined.
#[inline(never)]
fn convert_all<'a>(pool: &rayon::ThreadPool, bundle: &'a Bundle, flag: &u8) -> Converted<'a> {
    pool.install(|| {
        let actions = &bundle.actions;
        let flag = *flag;
        Converted {
            rows: actions.par_iter().map(|a| convert(a, flag)).collect(),
            bundle,
        }
    })
}

fn main() {
    black_box(convert_all as fn(_, _, _) -> _);
}
