use base::l1x::L1Map;
type Key = [u8; 20];
type Value = Vec<[u64; 19]>;
type Rows = Vec<(Key, Value)>;
type Index = L1Map<Key, Value>;
unsafe extern "Rust" {
    fn collect_rows(input: &[u64; 3]) -> Rows;
}
#[inline(never)]
pub fn gather(input: [u64; 3]) -> Rows {
    unsafe { collect_rows(&input) }
}
#[unsafe(no_mangle)]
pub fn central(source: &[u64; 3]) -> Index {
    L1Map::from_rows(gather(*source))
}
