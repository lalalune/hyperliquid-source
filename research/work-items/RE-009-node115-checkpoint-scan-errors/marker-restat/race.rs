use std::{cell::Cell, path::Path};
fn main() {
    let reads = Cell::new(0);
    let result = node115_checkpoint_discovery::scan_with_mode(Path::new("checkpoint"), || {
        reads.set(reads.get() + 1);
    });
    println!("rows={:?} mode_reads={}", result.map(|rows| rows.len()), reads.get());
}
