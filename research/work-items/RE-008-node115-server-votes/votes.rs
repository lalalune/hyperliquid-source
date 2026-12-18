use messages::{Address, L1Map, Signature, Tc};
use std::hint::black_box;
#[repr(C)]
struct Timeout(L1Map<Address, Signature>, [u64; 24]);
const _: () = assert!(size_of::<(Address, Timeout)>() == 248);
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(transparent)]
struct Kept(std::mem::ManuallyDrop<Tc>);
impl Drop for Kept {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: Kept owns the initialized field and releases it exactly once.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
#[repr(C)]
struct Votes(L1Map<Address, Timeout>, Option<Kept>);

#[inline(never)]
fn release<T>(a: T, b: T, slot: &mut Option<T>) {
    drop(a);
    *slot = None;
    drop(b)
}

#[no_mangle]
pub fn roots() {
    black_box(release::<Votes> as fn(_, _, _));
    black_box(std::ptr::drop_in_place::<std::collections::BTreeMap<Address, Timeout>> as *const ());
}
