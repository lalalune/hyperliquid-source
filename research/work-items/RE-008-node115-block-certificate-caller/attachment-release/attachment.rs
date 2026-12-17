use std::sync::atomic::{AtomicUsize, Ordering};
#[repr(C)]
pub struct Owner<T> {
    strong: AtomicUsize,
    weak: AtomicUsize,
    cap: usize,
    data: *mut T,
    len: usize,
}
#[repr(C)]
pub struct Entry {
    hash: [u8; 32],
    child: *mut Owner<u8>,
}
unsafe extern "C" {
    fn release_bytes(child: &*mut Owner<u8>);
    fn free_storage(data: *mut u8, size: usize, flags: i32);
}
/// # Safety
/// The slot must hold a live allocation at final strong release. Entries
/// must be initialized with valid counted references and matching capacity.
/// Helpers must honor the allocation contract. This is an offline ABI view.
#[no_mangle]
pub unsafe fn release_entries(slot: &*mut Owner<Entry>) {
    let owner = *slot;
    let list = &*owner;
    let data = list.data;
    for index in 0..list.len {
        let item = &*data.add(index);
        if (*item.child).strong.fetch_sub(1, Ordering::Release) == 1 {
            std::sync::atomic::fence(Ordering::Acquire);
            release_bytes(&item.child);
        }
    }
    if list.cap != 0 {
        free_storage(list.data.cast(), list.cap * size_of::<Entry>(), 0);
    }
    if owner.addr() != usize::MAX && list.weak.fetch_sub(1, Ordering::Release) == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        free_storage(owner.cast(), size_of::<Owner<Entry>>(), 0);
    }
}
