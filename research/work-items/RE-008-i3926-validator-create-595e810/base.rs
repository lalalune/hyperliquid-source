pub type Validators = std::collections::BTreeSet<[u8; 20]>;
use node115_base::daily_liner::DailyLiner;
use std::{collections::HashMap, hint::black_box, mem::offset_of, ptr::drop_in_place, sync::Arc};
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
        (self.0 .0)(self.0)
    }
}
#[repr(C)]
pub struct Pending(pub String, pub [u64; 4], pub Option<Notify>, pub [u64; 2]);
#[repr(C)]
pub struct Root {
    pub flag: u8,
    pub number: u64,
    pub rate: f64,
    pub name: String,
    pub pending: Option<Pending>,
    pub writer: Option<Owned>,
    pub a: HashMap<[u64; 5], ()>,
    pub limit: usize,
    pub period: u64,
    pub callback: fn() -> bool,
    pub b: HashMap<[u64; 4], ()>,
    pub c: HashMap<[u32; 5], ()>,
    pub d: HashMap<[u64; 4], ()>,
}
const _: () = {
    assert!(size_of::<Root>() == 0x208 && size_of::<Pending>() == 0x50);
    assert!(offset_of!(Root, a) == 0x130 && offset_of!(Root, b) == 0x178);
    assert!(offset_of!(Root, name) == 0x18 && offset_of!(Root, pending) == 0x30);
    assert!(offset_of!(Pending, 2) == 0x38 && offset_of!(Root, writer) == 0x80);
    assert!(offset_of!(Root, c) == 0x1a8 && offset_of!(Root, d) == 0x1d8);
};
#[inline(never)]
pub fn release(a: Arc<Validators>, b: Arc<Root>) {
    drop((a, b))
}
pub fn state() -> std::hash::RandomState {
    std::hash::RandomState::new()
}
