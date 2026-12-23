//! Independent event context candidate for node #115, 0x421dc00. MIT.
// replay.sh stages the existing MIT Uint encoder alongside this module.
mod abi;

#[inline(never)]
fn uint_triple(values: &[u64; 3]) -> Vec<u8> {
    let tokens = values.map(|n| abi::Token::Uint([n, 0, 0, 0]));
    abi::encode(&tokens)
}

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use tiny_keccak::{Hasher, Keccak};

#[inline(always)]
fn digest(bytes: impl AsRef<[u8]>) -> [u8; 32] {
    let mut out = [0; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes.as_ref());
    hasher.finalize(&mut out);
    out
}

#[inline(never)]
fn packed(values: &[u64; 3]) -> [u8; 32] {
    digest(
        node115_event_context_id::message_pack_preimage(values[0], values[1], values[2]).as_slice(),
    )
}
// The four target movabs operands are seed * K mod 2^64. FxHasher
// 2.1.0 adds each tuple member before multiplying, then rotates by 20.
#[inline(always)]
fn arithmetic(a: u64, b: u64, c: u64) -> [u8; 32] {
    use std::hash::{Hash, Hasher};
    let mut out = [0; 32];
    for (i, seed) in [8usize, 88, 888, 8888].into_iter().enumerate() {
        let mut h = rustc_hash::FxHasher::with_seed(seed);
        (a, b, c).hash(&mut h);
        out[8 * i..8 * i + 8].copy_from_slice(&h.finish().to_be_bytes());
    }
    out
}
// The first two fields always fit. A third field needs space for both
// its length byte and payload. Otherwise leave the digest tail intact.
#[inline(always)]
fn write_word(buf: &mut [u8], value: u64) -> &mut [u8] {
    let data = value.to_be_bytes();
    let mut skip = 0;
    while data.get(skip) == Some(&0) {
        skip += 1;
    }
    let trimmed = &data[skip..];
    let n = 8 - skip;
    if buf.len() < n + 1 {
        return buf;
    }
    buf[0] = n as u8;
    buf[1..1 + n].copy_from_slice(trimmed);
    &mut buf[1 + n..]
}

#[no_mangle]
pub fn event_context(mode: u8, a: u64, b: u64, c: u64) -> [u8; 32] {
    use node115_event_context_id::Source::*;
    let selection = match mode {
        0 | 1 => Arithmetic,
        2 if a > 0x19067a34 => Arithmetic,
        2 if a < 0xdf59bc0 => Abi,
        2 => MessagePack,
        _ if a > 0x2a166de8 => Arithmetic,
        _ if a > 0xd377be0 => MessagePack,
        _ => Abi,
    };
    let mut output = match selection {
        Arithmetic => arithmetic(a, b, c),
        Abi => digest(uint_triple(&[a, b, c])),
        MessagePack => packed(&[a, b, c]),
    };
    let rest = write_word(&mut output[10..], a);
    let rest = write_word(rest, b);
    write_word(rest, c);
    output
}

#[cfg(test)]
mod tests;
