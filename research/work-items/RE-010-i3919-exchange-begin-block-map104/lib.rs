extern crate base;
use std::collections::BTreeMap;
/// 104-byte map value. Drop order and offsets follow 0x243a410: three Vec with 16-byte
/// elements at +0/+0x18/+0x30, an 8-byte plain field at +0x48, Vec<String> at +0x50.
/// The nesting reproduces that placement (a flat struct moves the u64 last).
pub struct Inner104 {
    pub a: Vec<(u64, u64)>,
    pub b: Vec<(u64, u64)>,
    pub c: Vec<(u64, u64)>,
    pub x: u64,
}
pub struct Value {
    pub inner: Inner104,
    pub d: Vec<String>,
}
#[repr(transparent)]
pub struct E104(std::mem::ManuallyDrop<Value>);
impl Drop for E104 {
    #[inline(always)]
    fn drop(&mut self) {
        release(self);
    }
}
#[inline(never)]
extern "C" fn release(v: &mut E104) {
    // SAFETY: this wrapper owns its value and only drops it here.
    unsafe { std::mem::ManuallyDrop::drop(&mut v.0) }
}
#[unsafe(no_mangle)]
pub fn erase_tree(x: Box<BTreeMap<u64, E104>>) -> Box<dyn std::any::Any> {
    x
}
