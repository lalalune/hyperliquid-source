use std::hint::black_box;

fn main() {
    let input: &[u8] = black_box(&[0xc4, 0x00]);
    let decoded: Result<serde_bytes::ByteArray<2048>, rmp_serde::decode::Error> = rmp_serde::from_slice(input);
    black_box(decoded.is_ok());
}
