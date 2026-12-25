// MIT. Compile the range task across a crate boundary like the p13n harness.
pub mod arch;
use tokio::task::JoinHandle;

#[inline(never)]
pub fn spawn(reader: arch::BlockReader, start: u64, end: u64) -> JoinHandle<Vec<arch::Row>> {
    tokio::task::spawn_blocking(move || reader.range_query_inclusive(start, end))
}
