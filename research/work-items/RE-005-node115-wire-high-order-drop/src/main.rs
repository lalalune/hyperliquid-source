//! Preserve the decoded order payload destructor for ELF comparison.
use node115_alt_trading_action_deserialize::{
    payloads::OrderAction,
    types::{Order, SubBuilder},
};
use std::mem::{offset_of, size_of};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const _: () = {
    assert!(size_of::<Order>() == 56);
    assert!(size_of::<SubBuilder>() == 32);
    assert!(offset_of!(OrderAction, orders) == 0);
    assert!(offset_of!(OrderAction, builder) == 24);
};

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<OrderAction> as unsafe fn(*mut OrderAction));
}
