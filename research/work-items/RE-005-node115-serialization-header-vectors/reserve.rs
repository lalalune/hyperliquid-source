#[repr(align(32))]
pub struct Aligned([u8; 32]);

#[inline(never)]
pub fn more(
    hashes: &mut Vec<Hash>,
    h: Hash,
    n: usize,
    words: &mut Vec<u64>,
    aligned: &mut Vec<Aligned>,
    addresses: &mut Vec<[u8; 20]>,
) {
    hashes.push(h);
    words.reserve(n);
    aligned.reserve(n);
    addresses.reserve(n);
}
