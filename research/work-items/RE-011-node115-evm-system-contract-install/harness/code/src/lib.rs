//! MIT. Shared bytecode with a lazily computed hash. It is a separate crate because the node reaches
//! `Arc::drop_slow` through a GOT slot. Not compared.
use bytes::Bytes;
use std::mem::offset_of;
use std::sync::{Arc, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hash32(pub [u8; 32]);

#[repr(C)]
pub struct Code {
    pub head: [u64; 4],
    pub bytes: Bytes,
    pub original_len: usize,
    pub hash: OnceLock<Hash32>,
}
const _: () = assert!(offset_of!(Code, bytes) == 0x20 && offset_of!(Code, hash) == 0x48);

#[derive(Clone)]
pub struct Bytecode(pub Arc<Code>);
impl Bytecode {
    /// The code without the padding that analysis adds.
    #[inline]
    pub fn original(&self) -> &[u8] {
        &self.0.bytes[..self.0.original_len]
    }
    #[inline]
    pub fn hash(&self) -> Hash32 {
        *self.0.hash.get_or_init(|| compute_hash(self))
    }
}

/// Placeholder for the Keccak-256 hash of the code.
#[inline(never)]
pub fn compute_hash(code: &Bytecode) -> Hash32 {
    std::hint::black_box(Hash32([code.0.original_len as u8; 32]))
}
pub fn release(code: Bytecode) {
    drop(code)
}
