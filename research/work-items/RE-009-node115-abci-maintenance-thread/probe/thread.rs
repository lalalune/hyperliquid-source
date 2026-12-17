//! Instantiates the background thread that apply_block and its siblings start.
include!("alloc.rs");
use engine::{*, spawn::*, unit::*};
#[unsafe(no_mangle)]
pub fn entry() {
    use std::hint::black_box as b;
    b(start as fn(_, _));
    b(two as fn(_, _));
    b(text as fn(_));
    b(named as fn(_, _));
    b(boxed_error as fn(_) -> _);
    b(boxed_name as fn(_) -> _);
    b([filler0 as fn(&mut _, _), filler1, filler2]);
    b(other as fn(_));
}
