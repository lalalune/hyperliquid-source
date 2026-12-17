#![allow(dead_code)]
include!("../../../types.rs");

#[inline(never)]
pub fn run() {
    black_box(<VecDeque<((u64,u64),(u64,C12))> as Clone>::clone as fn(&VecDeque<((u64,u64),(u64,C12))>) -> VecDeque<((u64,u64),(u64,C12))>);
    black_box(<VecDeque<(A,C1)> as Clone>::clone as fn(&VecDeque<(A,C1)>) -> VecDeque<(A,C1)>);
    black_box(<VecDeque<(u32,C6)> as Clone>::clone as fn(&VecDeque<(u32,C6)>) -> VecDeque<(u32,C6)>);
    black_box(<VecDeque<(A,C8)> as Clone>::clone as fn(&VecDeque<(A,C8)>) -> VecDeque<(A,C8)>);
    black_box(<VecDeque<(u64,C9)> as Clone>::clone as fn(&VecDeque<(u64,C9)>) -> VecDeque<(u64,C9)>);
    black_box(<VecDeque<(u64,C10)> as Clone>::clone as fn(&VecDeque<(u64,C10)>) -> VecDeque<(u64,C10)>);
    black_box(<VecDeque<(A,C11)> as Clone>::clone as fn(&VecDeque<(A,C11)>) -> VecDeque<(A,C11)>);
    black_box(<VecDeque<([u64;3],C12)> as Clone>::clone as fn(&VecDeque<([u64;3],C12)>) -> VecDeque<([u64;3],C12)>);
    black_box(<VecDeque<P2> as Clone>::clone as fn(&VecDeque<P2>) -> VecDeque<P2>);
    black_box(<VecDeque<([u64;4],P2)> as Clone>::clone as fn(&VecDeque<([u64;4],P2)>) -> VecDeque<([u64;4],P2)>);
    black_box(<VecDeque<(A,S2)> as Clone>::clone as fn(&VecDeque<(A,S2)>) -> VecDeque<(A,S2)>);
}

#[inline(never)]
pub fn pad() {
    black_box(<BTreeMap<u32, [u8; 1]> as Clone>::clone as fn(&BTreeMap<u32, [u8; 1]>) -> BTreeMap<u32, [u8; 1]>);
}
