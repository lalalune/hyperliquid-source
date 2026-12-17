#![forbid(unsafe_code)]
use std::sync::Arc;
#[repr(C)]
pub struct Builder { pub data: [u64; 25] }
impl Drop for Builder {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(&mut self.data); }
}
#[repr(C)]
pub struct Forwarder { pub builder: Builder, pub chain: u8 }
#[inline(never)]
pub fn builder_new(flag: bool) -> Builder {
    std::hint::black_box(flag);
    Builder { data: std::hint::black_box([0u64; 25]) }
}
#[inline(never)]
pub fn force_drop_arc(a: Arc<Forwarder>) {
    std::hint::black_box(&a);
    drop(a);
}
