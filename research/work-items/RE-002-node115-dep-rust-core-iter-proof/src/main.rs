// Layout representative only. The concrete target types are unknown.
#[repr(C)]
struct Item([u64; 5], Payload, [u64; 4]);

// Keep a separate destructor boundary for the normal and unwind loops.
struct Payload(std::mem::ManuallyDrop<std::collections::BTreeMap<[u8; 1], [u64; 0]>>);

impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: this is the sole drop of the initialized inner map.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}

// Requires a uniquely owned, live iterator that will not be dropped again.
#[unsafe(no_mangle)]
unsafe fn release(p: *mut core::iter::Map<std::vec::IntoIter<Item>, fn(Item)>) {
    unsafe { core::ptr::drop_in_place(p) }
}

fn main() {
    std::hint::black_box(release);
}

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
