//! Signature-only stand-in: the harness calls these two functions and never runs. Both may panic,
//! as the real ones may, so callers keep their landing pads. This is not an LZ4 implementation.
pub mod block {
    #[derive(Debug)]
    pub enum DecompressError { OutputTooSmall { expected: usize, actual: usize }, LiteralOutOfBounds, ExpectedAnotherByte, OffsetOutOfBounds }
    impl std::fmt::Display for DecompressError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("decompress") }
    }
    impl std::error::Error for DecompressError {}
    #[inline(never)]
    pub fn compress_prepend_size(input: &[u8]) -> Vec<u8> { assert!(input.len() < 1 << 31); input.to_vec() }
    #[inline(never)]
    pub fn decompress_size_prepended(input: &[u8]) -> Result<Vec<u8>, DecompressError> {
        if input.len() < 4 { return Err(DecompressError::ExpectedAnotherByte) }
        Ok(input[4..].to_vec())
    }
}
