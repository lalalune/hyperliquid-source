use node115_base::daily_liner::DailyLiner;
use std::{collections::HashMap, hint::black_box, mem::offset_of, ptr::drop_in_place, sync::Arc};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(transparent)]
pub struct Owned(std::mem::ManuallyDrop<DailyLiner>);
// This sole owner drops the writer once. ManuallyDrop disables automatic cleanup.
impl Drop for Owned {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
pub struct Callback(pub &'static fn(&Callback));
pub struct Notify(pub &'static Callback);
impl Drop for Notify {
    #[inline]
    fn drop(&mut self) {
        (self.0.0)(self.0)
    }
}
#[repr(C)]
pub struct Pending(pub String, pub [u64; 4], pub Option<Notify>, pub [u64; 2]);
#[repr(C)]
pub struct Wide(pub HashMap<[u64; 5], ()>, pub [u64; 3]);
pub struct Core {
    pub a: Wide,
    pub b: HashMap<[u64; 4], ()>,
    pub name: String,
    pub pending: Option<Pending>,
    pub c: HashMap<[u32; 5], ()>,
    #[cfg(control)]
    pub writer: Option<DailyLiner>,
    #[cfg(not(control))]
    pub writer: Option<Owned>,
    pub d: HashMap<[u64; 4], ()>,
}
#[repr(C)]
pub struct Root(pub [u64; 3], pub Core);
#[inline(never)]
pub fn cloned(p: &Arc<Root>) {
    let _value = black_box(Arc::clone(p));
}
fn main() {
    black_box(cloned as *const ());
    black_box(drop_in_place::<DailyLiner> as *const ());
    black_box(drop_in_place::<Arc<Root>> as *const ());
}

const _: () = {
    assert!(size_of::<Root>() == 0x208 && size_of::<Pending>() == 0x50);
    assert!(offset_of!(Root, 1) == 0x18);
    assert!(offset_of!(Core, a) == 0x118 && offset_of!(Core, b) == 0x160);
    assert!(offset_of!(Core, name) == 0 && offset_of!(Core, pending) == 0x18);
    assert!(offset_of!(Pending, 2) == 0x38 && offset_of!(Core, writer) == 0x68);
    assert!(offset_of!(Core, c) == 0x190 && offset_of!(Core, d) == 0x1c0);
};
