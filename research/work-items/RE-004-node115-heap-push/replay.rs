// Compile the existing vector tests with this packet as the implementation.
extern crate self as node115_spot_scalar_conversions;
include!("queue.rs");
#[path = "../../../src/node115-spot-scalar-conversions/tests/heap_vectors.rs"]
mod vectors;

#[export_name = "grow_one"]
unsafe fn reserve(q: *mut Heap) {
    let mut v = Vec::from_raw_parts((*q).ptr, (*q).len, (*q).cap);
    v.reserve(1);
    let (ptr, len, cap) = v.into_raw_parts();
    *q = Heap { cap, ptr, len };
}

pub fn enqueue_side_two(rows: &mut Vec<[u8; 40]>, entry: &[u8; 40]) {
    // Every 40-byte pattern is valid. Keep the vector aligned for Entry.
    let mut v = Vec::<Entry>::with_capacity(rows.capacity());
    v.extend(
        rows.iter()
            .map(|row| unsafe { std::mem::transmute::<[u8; 40], Entry>(*row) }),
    );
    let (ptr, len, cap) = v.into_raw_parts();
    let mut heap = Heap { ptr, len, cap };
    unsafe {
        push_item(&mut heap, std::mem::transmute::<[u8; 40], Entry>(*entry));
        let v = Vec::from_raw_parts(heap.ptr, heap.len, heap.cap);
        *rows = Vec::with_capacity(v.capacity());
        rows.extend(
            v.into_iter()
                .map(|item| std::mem::transmute::<Entry, [u8; 40]>(item)),
        );
    }
}
