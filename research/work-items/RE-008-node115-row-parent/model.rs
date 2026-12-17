#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::{cell::UnsafeCell, hint::black_box};
#[repr(C)]
struct Row([u64; 2], String, [u64; 10], Option<String>, [u64; 3]);
// UnsafeCell models a field laid out last and dropped first.
struct State {
    nested: UnsafeCell<Nested>,
    text: String,
    payload: up::Wv,
}
#[repr(C)]
// The nested drop is an opaque, potentially unwinding call in this comparison.
struct Nested(
    Option<String>,
    Option<String>,
    Vec<Box<dyn Fn()>>,
    Vec<String>,
    u64,
);
#[repr(C)]
struct Pending(State, Rows);
enum Rows {
    Values(Vec<Row>),
    V0,
    V1,
}
const _: () = assert!(std::mem::size_of::<State>() == 176);
fn main() {
    black_box(std::ptr::drop_in_place::<Option<Pending>> as unsafe fn(*mut _));
    black_box(std::ptr::drop_in_place::<State> as unsafe fn(*mut _));
    black_box(std::ptr::drop_in_place::<Nested> as unsafe fn(*mut _));
    black_box(std::ptr::drop_in_place::<Rows> as unsafe fn(*mut _));
}

const _: () = {
    assert!(std::mem::offset_of!(State, nested) == 72);
    assert!(std::mem::offset_of!(State, payload) == 24);
    assert!(std::mem::offset_of!(Pending, 1) == 176);
    assert!(std::mem::size_of::<Row>() == 168);
    assert!(std::mem::offset_of!(Row, 3) == 120);
};
