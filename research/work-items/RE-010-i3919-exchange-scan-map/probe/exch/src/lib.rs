//! MIT. Exchange L1Map probe for the two parallel state scans in node #115.
pub use base::l1x::L1Map;
pub type K = [u8; 20];
pub type V = Vec<[u64; 2]>;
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
const _: () = {
    assert!(size_of::<(K, V)>() == 48);
    assert!(std::mem::offset_of!((K, V), 1) == 24);
    assert!(size_of::<L1Map<K, V>>() == 32);
};
