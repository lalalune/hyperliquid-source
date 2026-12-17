//! Crate of the status type. Only the variants that shape the drop glue and the size are listed.
#[allow(dead_code)]
#[repr(u16, align(16))]
pub enum Status {
    Message { a: [u8; 20], b: [u8; 20], c: [u8; 32], detail: Vec<u8> } = 0,
    Rejected = 0xc6,
    Shared { detail: std::sync::Arc<dyn std::any::Any + Send + Sync> } = 0x1a0,
    Nested { detail: Vec<Status> } = 0x1a1,
}
unsafe extern "Rust" { fn ext_base_string(p: &Status, flag: bool) -> String; }
#[inline(never)]
pub fn text(e: &Status, flag: bool) -> String { unsafe { ext_base_string(e, flag) } }
