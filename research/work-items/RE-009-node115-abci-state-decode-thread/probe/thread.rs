//! Instantiates one of the four threads.
include!("alloc.rs");
use engine::{*, spawn::*, unit::*};
#[unsafe(no_mangle)]
pub fn entry() {
    use std::hint::black_box as b;
    #[cfg(not(load))]
    b(start as fn(_, _));
    b(two as fn(_, _));
    b(text as fn(_));
    b(named as fn(_, _));
    b(boxed_error as fn(_) -> _);
    b(boxed_name as fn(_) -> _);
    b([filler0 as fn(&mut _, _), #[cfg(not(copy))] filler1, filler2]);
    b(other as fn(_));
    b(errors as fn(_));
    b(set_error as fn(_, _));
    b(results as fn(_));
    b(states as fn(_));
    b(set_state as fn(_, _));
    b(state as fn(_));
    b(io as fn(_) -> _);
    b(decode_thread as fn(_) -> _);
    #[cfg(load)]
    b(s_load as fn(_) -> _);
    #[cfg(upload)]
    b(s_upload as fn(_, _, _));
    #[cfg(copy)]
    b(s_copy as fn(_, _));
    #[cfg(forever)]
    { b(s_forever as fn(_)); b(other_forever as fn(_)); }
}
