#![allow(dead_code)]
include!("../../../RE-010-i3919-exchange-l1map-row-clones/types.rs");


#[inline(never)]
pub fn run() {
    black_box(<VecDeque<([u32;3],Vec<[u64;4]>)> as Clone>::clone as fn(&VecDeque<([u32;3],Vec<[u64;4]>)>) -> VecDeque<([u32;3],Vec<[u64;4]>)>);
    black_box(<VecDeque<([u64;4],C7)> as Clone>::clone as fn(&VecDeque<([u64;4],C7)>) -> VecDeque<([u64;4],C7)>);
    black_box(<VecDeque<(u64,S4)> as Clone>::clone as fn(&VecDeque<(u64,S4)>) -> VecDeque<(u64,S4)>);
    black_box(<VecDeque<(A,C1)> as Clone>::clone as fn(&VecDeque<(A,C1)>) -> VecDeque<(A,C1)>);
    black_box(<VecDeque<(u32,C6)> as Clone>::clone as fn(&VecDeque<(u32,C6)>) -> VecDeque<(u32,C6)>);
    black_box(<VecDeque<(A,C8)> as Clone>::clone as fn(&VecDeque<(A,C8)>) -> VecDeque<(A,C8)>);
    black_box(<VecDeque<(u64,C9)> as Clone>::clone as fn(&VecDeque<(u64,C9)>) -> VecDeque<(u64,C9)>);
    black_box(<VecDeque<(u64,C10)> as Clone>::clone as fn(&VecDeque<(u64,C10)>) -> VecDeque<(u64,C10)>);
    black_box(<VecDeque<(A,C11)> as Clone>::clone as fn(&VecDeque<(A,C11)>) -> VecDeque<(A,C11)>);
    black_box(<VecDeque<([u64;3],C12)> as Clone>::clone as fn(&VecDeque<([u64;3],C12)>) -> VecDeque<([u64;3],C12)>);
    black_box(<VecDeque<P2> as Clone>::clone as fn(&VecDeque<P2>) -> VecDeque<P2>);
    black_box(<VecDeque<([u64;4],P2)> as Clone>::clone as fn(&VecDeque<([u64;4],P2)>) -> VecDeque<([u64;4],P2)>);
}

#[inline(never)]
pub fn pad() {
    black_box(<BTreeMap<u32, [u8; 1]> as Clone>::clone as fn(&BTreeMap<u32, [u8; 1]>) -> BTreeMap<u32, [u8; 1]>);
    black_box(<BTreeMap<u32, [u8; 8]> as Clone>::clone as fn(&BTreeMap<u32, [u8; 8]>) -> BTreeMap<u32, [u8; 8]>);
    black_box(VecDeque::<[u8; 3]>::make_contiguous as fn(&mut VecDeque<[u8; 3]>) -> &mut [[u8; 3]]);
    black_box(VecDeque::<[u8; 8]>::make_contiguous as fn(&mut VecDeque<[u8; 8]>) -> &mut [[u8; 8]]);
    black_box(VecDeque::<[u8; 13]>::make_contiguous as fn(&mut VecDeque<[u8; 13]>) -> &mut [[u8; 13]]);
    black_box(VecDeque::<[u8; 18]>::make_contiguous as fn(&mut VecDeque<[u8; 18]>) -> &mut [[u8; 18]]);
    black_box(VecDeque::<[u8; 23]>::make_contiguous as fn(&mut VecDeque<[u8; 23]>) -> &mut [[u8; 23]]);
    black_box(VecDeque::<[u8; 28]>::make_contiguous as fn(&mut VecDeque<[u8; 28]>) -> &mut [[u8; 28]]);
    black_box(VecDeque::<[u8; 33]>::make_contiguous as fn(&mut VecDeque<[u8; 33]>) -> &mut [[u8; 33]]);
    black_box(VecDeque::<[u8; 38]>::make_contiguous as fn(&mut VecDeque<[u8; 38]>) -> &mut [[u8; 38]]);
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    run();
    pad();
}
