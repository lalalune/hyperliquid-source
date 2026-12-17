//! RE-010 probe (MIT) for the exchange L1Map row builder 0x4dc00f0 in node #115.
//! 0x4dc00f0 takes a Vec of 40-byte rows (u64 key, 32-byte value whose drop frees a byte buffer
//! with capacity at +8 and pointer at +16 of the value) and builds an L1Map. Its two callers are in
//! exchange windows 0x50fab20 and 0x50fb780. The target does not return the sret pointer in rax,
//! so the builder is a private, internal-linkage function whose unused return LLVM removed; a
//! private non-generic inline(never) wrapper reproduces that. (u64, String) is a layout stand-in.
pub use base::l1x::L1Map;
pub type V = (u64, String);
unsafe extern "Rust" {
    fn src_rows() -> Vec<(u64, V)>;
    fn sink(m: &L1Map<u64, V>);
}
#[inline(never)]
fn rows_map(v: Vec<(u64, V)>) -> L1Map<u64, V> {
    L1Map::from_rows(v)
}
#[unsafe(no_mangle)]
pub fn zz_a() {
    let m = rows_map(unsafe { src_rows() });
    unsafe { sink(&m) }
}
#[unsafe(no_mangle)]
pub fn zz_b(v: Vec<(u64, V)>) {
    let m = rows_map(v);
    unsafe { sink(&m) }
}
