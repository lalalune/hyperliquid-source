// MIT. Layout-only probe, not the recovered Vault data type.
#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;
#[repr(u64)]
pub enum Tag { A, B, C }
#[repr(C)]
pub struct Value { tag: Tag, opaque: [u64; 22] }
impl Drop for Value {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(self); }
}
operations! { vault: Bytes<20> => crate::Value; }
