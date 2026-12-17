#![forbid(unsafe_code)]
#[path = "../RE-009-i3910-a-root-scalars/lib.rs"]
mod writer;
pub use writer::{stream, Sink};

impl Default for Sink {
    fn default() -> Self {
        Self(node115_abci_blake3::Blake3Hasher::new())
    }
}
