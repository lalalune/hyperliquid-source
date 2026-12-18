#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
use std::collections::LinkedList;
use std::ptr::drop_in_place;
#[repr(C)]
struct Item([u64; 3], Vec<[u64; 19]>);
#[repr(C)]
struct Entry([u64; 3], Option<Vec<[u64; 2]>>, [u64; 2]);
fn main() {
    std::hint::black_box((
        drop_in_place::<LinkedList<Vec<Item>>> as unsafe fn(*mut _),
        drop_in_place::<Vec<Entry>> as unsafe fn(*mut _),
    ));
}
