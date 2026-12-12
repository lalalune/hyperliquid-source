use std::hint::black_box;
fn main() {
    let mut hasher = blake3::Hasher::new();
    let bytes = black_box(&[0u8; 4096][..]);
    for block in bytes.chunks(black_box(2048)) {
        hasher.update(black_box(block));
    }
    black_box(hasher.finalize());
    hasher.finalize_xof().fill(black_box(&mut [0u8;128]));
}
