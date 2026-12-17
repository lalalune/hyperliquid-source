//! The serializer crate's growable byte sink. MIT. It is a crate of its own because #115 inlines
//! `with_capacity` only after the first optimization pass.
pub struct VecWriter {
    pub inner: Vec<u8>,
}
impl VecWriter {
    pub fn with_capacity(n: usize) -> VecWriter {
        VecWriter { inner: Vec::with_capacity(n) }
    }
}
