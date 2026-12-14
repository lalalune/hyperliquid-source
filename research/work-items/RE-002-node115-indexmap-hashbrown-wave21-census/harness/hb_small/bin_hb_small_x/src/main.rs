#![forbid(unsafe_code)]
//! Program x of the hb_small lane: `IndexMap::clone`. The harness modules live in the bin crate
//! (not a separate lib) because rustc shortens save-temps object names past 143 characters,
//! which would hide `hl_w21_ihb_lib_hb_small_x` objects from the census object glob.
//! Module `heavy` instantiates many unrelated `Vec<T>` / hashbrown methods so that the
//! `alloc::vec` and `hashbrown::raw` codegen units are large, while the small clone-caller and
//! `indexmap::map::core` units are merged together by rustc's default tiny-CGU merging.
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
mod h;
mod heavy;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 { return; }
    h::run_all(args[1].as_bytes());
    heavy::run_all(args[1].as_bytes());
}
