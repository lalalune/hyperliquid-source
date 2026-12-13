#![forbid(unsafe_code)]
use node115_rocksdb_checkpoint as native;
mod probe;
fn main() {
    probe::exercise();
}
