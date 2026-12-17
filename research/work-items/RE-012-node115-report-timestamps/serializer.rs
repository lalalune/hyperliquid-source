// Keep the separate timestamp, direction, error and row-reservation paths.
// Only compiled to an object. This driver is never executed.
use chrono::NaiveDateTime;
use serde::Serialize;
use serde_json::Serializer;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn roots() {
    black_box(
        <NaiveDateTime as Serialize>::serialize::<&mut Serializer<&mut Vec<u8>>> as *const (),
    );
    black_box(Vec::<(net_utils::tcp::asynchronous::Key, f64)>::reserve as *const ());
    black_box(<str as Serialize>::serialize::<&mut Serializer<&mut Vec<u8>>> as *const ());
    black_box(std::ptr::drop_in_place::<serde_json::Error> as *const ());
}
