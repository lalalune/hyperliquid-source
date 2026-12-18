//! MIT. Monomorphize the 24-byte row builder at 0x4dbf780.
//! Private wrapper matches the observed internal ABI (no returned sret pointer).
pub use base::l1x::L1Map;
pub type V = (u64, u64);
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
