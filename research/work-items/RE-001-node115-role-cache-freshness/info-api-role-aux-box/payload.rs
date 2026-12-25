#![no_main]

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The destructor needs only the common drop, size and alignment slots.
pub trait Payload {}

#[no_mangle]
pub fn release(value: Box<dyn Payload>) {
    drop(value)
}
