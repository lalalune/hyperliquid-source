// MIT. Retain the field visitors and list cleanup without linking.
include!(env!("ALLOCATOR"));

#[repr(C)]
struct Cell<T>([u64; 3], Vec<T>);

fn main() {
    use std::collections::LinkedList;
    use std::hint::black_box;
    use std::ptr::drop_in_place;
    black_box(drop_in_place::<LinkedList<Vec<Cell<[u64; 2]>>>> as *const ());
    black_box(drop_in_place::<LinkedList<Vec<Cell<[u8; 16]>>>> as *const ());
    black_box(drop_in_place::<LinkedList<Vec<Cell<u64>>>> as *const ());
    black_box(types::decode_all as *const ());
}
