#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/rocksdb-checkpoint/lib.rs"]
pub mod native;
#[path = "probe.rs"]
mod probe;
fn main() {
    probe::exercise();
}
