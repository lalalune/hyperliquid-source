// RE-009 #3923. Concrete caller of the MIT L1Map::from_rows probe.
use base::l1x::L1Map;
type Key = [u8; 20];
type Value = [u64; 9];
type Row = (Key, Value);

#[inline(never)]
fn rows_map(rows: Vec<Row>) -> L1Map<Key, Value> {
    L1Map::from_rows(rows)
}

#[unsafe(no_mangle)]
pub fn collect_ready(rows: Vec<Row>) -> L1Map<Key, Value> {
    rows_map(rows)
}
