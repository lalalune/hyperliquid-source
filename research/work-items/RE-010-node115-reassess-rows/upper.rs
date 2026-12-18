use base::l1x::L1Map;
type Key = [u8; 20];
type Value = Vec<[u64; 19]>;
type Rows = Vec<(Key, Value)>;
type Index = L1Map<Key, Value>;
unsafe extern "Rust" {
    fn sink(m: &Index);
    fn gather(source: [u64; 3]) -> Rows;
}
#[inline(never)]
fn rows_map(v: Rows) -> Index {
    L1Map::from_rows(v)
}
#[unsafe(no_mangle)]
pub fn upper(v: Rows) {
    let m = rows_map(v);
    unsafe { sink(&m) }
}
#[unsafe(no_mangle)]
pub fn central(source: [u64; 3]) -> Index {
    L1Map::from_rows(unsafe { gather(source) })
}
