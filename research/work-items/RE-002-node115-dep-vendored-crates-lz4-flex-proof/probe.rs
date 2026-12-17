pub fn enc(x: &[u8]) -> Vec<u8> {
    lz4_flex::compress_prepend_size(x)
}
pub fn dec(x: &[u8]) -> Vec<u8> {
    lz4_flex::decompress_size_prepended(x).unwrap()
}
pub fn into(x: &[u8], out: &mut [u8]) -> usize {
    lz4_flex::decompress_into(x, out).unwrap()
}
