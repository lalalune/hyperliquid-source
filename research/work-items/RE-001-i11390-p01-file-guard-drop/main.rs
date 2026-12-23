//! Probe binary for the node 115 temp-file guard drop (0x15ab1f0). MIT.
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use base::fu::*;
use std::hint::black_box as b;

/// Owns a file path and removes the file when dropped (type name chosen here).
struct RemoveOnDrop(String);
impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Err(e) = remove_file_if_exists(&self.0) {
            drop(e)
        }
    }
}

/// Negative control: the same guard with a let-underscore discard (expected to differ in one compare).
struct ControlDiscard(String);
impl Drop for ControlDiscard {
    fn drop(&mut self) {
        let _ = remove_file_if_exists(&self.0);
    }
}

fn main() {
    for n in ["x", "y", "z"] {
        let g = RemoveOnDrop(tmp_path(b(n)));
        b(&g);
        b(find(b(&g.0)));
        b(file_n_lines(b(&g.0)).is_ok());
        b(find(b(&g.0)));
        let c = ControlDiscard(tmp_path(b(n)));
        b(&c);
        b(find(b(&c.0)));
        b(file_n_lines(b(&c.0)).is_ok());
        b(find(b(&c.0)));
    }
}
