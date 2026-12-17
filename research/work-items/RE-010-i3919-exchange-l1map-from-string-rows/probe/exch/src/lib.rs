//! RE-010 probe (MIT) for the exchange L1Map row builder 0x4dbf670 in node 115.
//! 0x4dbf670 takes a Vec of 32-byte rows (a String key compared by length then bcmp in the dedup
//! callee 0x5b2cd40, and an 8-byte value with no drop) and builds an L1Map. Its two direct call
//! sites lie in 0x50fa520 and 0x50fa820, unregistered 766-byte siblings of the exchange windows
//! 0x50fab20 and 0x50fb780. As for 0x4dc00f0, a private non-generic inline(never) wrapper
//! reproduces the missing sret return. u64 is a layout stand-in for the value.
pub use base::l1x::L1Map;
pub type K = String;
pub type V = u64;
unsafe extern "Rust" {
    fn src_rows() -> Vec<(K, V)>;
    fn sink(m: &L1Map<K, V>);
}
#[inline(never)]
fn rows_map(v: Vec<(K, V)>) -> L1Map<K, V> {
    L1Map::from_rows(v)
}
#[unsafe(no_mangle)]
pub fn zz_a() {
    let m = rows_map(unsafe { src_rows() });
    unsafe { sink(&m) }
}
#[unsafe(no_mangle)]
pub fn zz_b(v: Vec<(K, V)>) {
    let m = rows_map(v);
    unsafe { sink(&m) }
}
