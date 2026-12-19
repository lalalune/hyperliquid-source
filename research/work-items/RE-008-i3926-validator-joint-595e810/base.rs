pub type Validators = std::collections::BTreeSet<[u8; 20]>;
use node115_base::daily_liner::DailyLiner;
use std::{collections::HashMap, mem::offset_of, sync::Arc};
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

// Layout hypotheses. Only the value one and the nonzero limit 10000 are observed.
#[allow(dead_code)]
#[repr(u64)]
pub enum Mode {
    Off,
    On,
}
#[repr(C)]
pub struct Header(pub u8, pub Mode, pub f64);
#[repr(C)]
pub struct Params(pub std::num::NonZeroUsize, pub u64, pub fn() -> bool);
pub struct Root {
    pub header: Header,
    pub a: HashMap<[u64; 5], ()>,
    pub params: Params,
    pub b: HashMap<[u64; 4], ()>,
    pub name: String,
    pub pending: Option<Pending>,
    pub c: HashMap<[u32; 5], ()>,
    pub writer: Option<DailyLiner>,
    pub d: HashMap<[u64; 4], ()>,
}
const _: () = {
    assert!(size_of::<Root>() == 0x208 && size_of::<Pending>() == 0x50);
    assert!(offset_of!(Root, header) == 0 && offset_of!(Root, params) == 0x160);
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
