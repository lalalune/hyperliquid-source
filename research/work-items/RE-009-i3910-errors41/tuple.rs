// MIT. Hold the actual, two-buffer report variant in an ordinary tuple.
include!("allocator.rs");
mod row;
use row::Error;

type Row = ([u64; 7], Result<[u64; 4], Error>);
const _: () = assert!(std::mem::size_of::<Row>() == 96);

#[no_mangle]
pub fn release(rows: Vec<Row>) {
    drop(rows)
}

#[no_mangle]
pub fn retain(row: Row) {
    drop(row)
}
