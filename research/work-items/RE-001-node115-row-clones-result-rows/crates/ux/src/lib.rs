#![allow(dead_code)]
include!("../../../types.rs");

macro_rules! clone {
    ($t:ty) => {
        black_box(<VecDeque<$t> as Clone>::clone as fn(&VecDeque<$t>) -> VecDeque<$t>);
    };
}

#[inline(never)]
pub fn run() {
    clone!(([u64; 3], R2));
    clone!((u64, Q6));
    clone!(([u64; 4], Q7));
    clone!(([u64; 4], Q6));
    clone!(([u64; 3], R5));
    clone!(([u64; 2], Vec<W4>));
    clone!(([u64; 8], Q7));
    clone!(R2);
    clone!(([u64; 3], T3));
    clone!((Act, P2));
    clone!(S1);
    clone!(ActRow);
    // Company only: further users of the action clone keep it out of line, as #115 calls it (0x565a210).
    clone!((Act, M1));
    clone!((Act, M2));
    clone!((Act, MN));
    clone!((ActW, M1));
    clone!((Option<ActW>, M2));
    clone!((ActW, MN));
}
