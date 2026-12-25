use node115_scheduled_factor::scheduled::{initialize, Cell, Observer};
use std::mem::MaybeUninit;

type Tail = [MaybeUninit<u64>; 74];

extern "Rust" {
    fn construct(flag: bool, name: &str, initial: f64) -> Observer<Tail>;
}

// Object emission only. No implementation of the foreign boundary is linked.
#[no_mangle]
pub unsafe fn scheduled() -> Cell<Tail> {
    initialize(|flag, name, initial| unsafe { construct(flag, name, initial) })
}
