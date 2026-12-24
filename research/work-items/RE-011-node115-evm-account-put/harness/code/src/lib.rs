//! MIT. Shared bytecode with a lazily computed hash. It is a separate crate because the node reaches
//! `Arc::drop_slow` and the slice destructor through GOT slots. Not compared.
use std::sync::{Arc, OnceLock};

/// Little-endian limbs or plain hash bytes; only equality matters here.
pub type Word = [u64; 4];

#[repr(C)]
pub struct Code {
    pub head: [u64; 7],
    pub bytes: *const u8,
    pub len: usize,
    pub hash: OnceLock<Word>,
}
impl Drop for Code {
    fn drop(&mut self) {
        std::hint::black_box(self.bytes);
    }
}

#[derive(Clone)]
pub struct Bytecode(pub Arc<Code>);
impl Bytecode {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.len == 0
    }
    #[inline]
    pub fn hash(&self) -> Word {
        *self.0.hash.get_or_init(|| compute_hash(self))
    }
}

/// Placeholder for the Keccak hash of the code.
#[inline(never)]
pub fn compute_hash(code: &Bytecode) -> Word {
    std::hint::black_box([code.0.len as u64; 4])
}
pub fn release(code: Bytecode) {
    drop(code)
}
/// Placeholder for `rocksdb_pinnableslice_destroy`.
#[inline(never)]
pub fn destroy_slice(slice: *mut u8) {
    std::hint::black_box(slice);
}
