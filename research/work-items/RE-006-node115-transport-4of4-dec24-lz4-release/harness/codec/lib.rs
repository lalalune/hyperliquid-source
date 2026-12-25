//! The compression helper below both polls. In #115 one copy of the compressor serves both (0x477e950, 0x477f040), so it
//! was compiled in a crate that both use. `frame` is the user there that is not inlined away; its name is a stand-in.
pub mod block {
    #[inline]
    pub fn compress_prepend_size(input: &[u8]) -> Vec<u8> {
        lz4_flex::block::compress_prepend_size(input)
    }
}

pub fn frame(input: &[u8]) -> Vec<u8> {
    lz4_flex::block::compress_prepend_size(input)
}
