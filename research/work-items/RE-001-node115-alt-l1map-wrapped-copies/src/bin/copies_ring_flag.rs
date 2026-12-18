#![allow(dead_code)]
include!("../../../RE-010-i3919-exchange-l1map-row-clones/types.rs");

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(<VecDeque<(u8,S1)> as Clone>::clone as fn(&VecDeque<(u8,S1)>) -> VecDeque<(u8,S1)>);
    black_box(<VecDeque<(bool,S1)> as Clone>::clone as fn(&VecDeque<(bool,S1)>) -> VecDeque<(bool,S1)>);
}
