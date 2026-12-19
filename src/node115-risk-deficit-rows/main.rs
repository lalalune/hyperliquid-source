//! Independently authored reconstruction (MIT) of node 115 0x3c6df60, L1Map::from_par_iter for
//! the rows of the all-accounts deficit scan: it collects (user, deficits) rows into a Vec (rayon
//! par_extend, 0x3d9bdf0), sorts them by user key (stable sort: insertion sort 0x436cfe0 up to 20
//! rows, driftsort through the GOT above), keeps the last row per user (Vec::dedup_by, 0x3d9b560)
//! and returns a ring (VecDeque shrunk to fit, 0x4566240) of at most 64 rows or a BTreeMap
//! (FromIterator, 0x388d9c0) above 64. Names are inferred.
//! Compared by research/work-items/RE-007-node115-risk-deficit-rows.

pub use rows as scan;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
fn main() {
    black_box(state::push_row as fn(_, _));
    let args: Option<(
        &indexmap::IndexMap<state::User, state::Account>,
        &scan::Params,
        &state::am::Oracle,
        &state::margin_resolver::Store,
    )> = black_box(None);
    if let Some((s, p, o, st)) = args {
        match scan::deficits_all(s, p, o, st) {
            scan::L1Map::Small(r) => println!("{}", r.len()),
            scan::L1Map::Large(t) => println!("{}", t.len()),
        }
    }
}
