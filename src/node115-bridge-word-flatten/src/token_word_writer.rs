//! Safe projection of node #115 0x169df80..0x169e1c4.
//! Dynamic payload encoding remains an explicit callee supplied by the caller.
//! Native descriptor layout, allocator and panic ABI are not exposed.
extern crate alloc;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug)]
pub enum WordToken<'a> {
    Address(&'a [u8; 20]),
    FixedBytes(&'a [u8]),
    Bytes(&'a [u8]),
    Int(&'a [u64; 4]),
    Uint(&'a [u64; 4]),
    Bool(bool),
    String(&'a [u8]),
    FixedArray,
    Array,
    Tuple,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnsupportedCompound;

/// Append one raw token's words, retaining existing output in order.
///
/// Tags 2 and 6 delegate to the byte-tail encoder at the native direct tail
/// edge 0x169dfcf -> 0x169de60. Compound tokens must first be normalized by
/// the enclosing encoder; the native helper panics if one reaches this layer.
/// This safe projection returns an error without modifying the destination.
#[inline(never)]
pub fn append_token_words(
    output: &mut Vec<[u8; 32]>,
    token: WordToken<'_>,
    append_dynamic: fn(&mut Vec<[u8; 32]>, &[u8]),
) -> Result<(), UnsupportedCompound> {
    match token {
        WordToken::Address(address) => {
            let mut word = [0; 32];
            word[12..].copy_from_slice(address);
            output.push(word);
        }
        WordToken::FixedBytes(bytes) => {
            for chunk in bytes.chunks(32) {
                let mut word = [0; 32];
                word[..chunk.len()].copy_from_slice(chunk);
                output.push(word);
            }
        }
        WordToken::Bytes(bytes) | WordToken::String(bytes) => append_dynamic(output, bytes),
        WordToken::Int(limbs) | WordToken::Uint(limbs) => {
            let mut word = [0; 32];
            for (slot, limb) in word.chunks_exact_mut(8).zip(limbs.iter().rev()) {
                slot.copy_from_slice(&limb.to_be_bytes());
            }
            output.push(word);
        }
        WordToken::Bool(value) => {
            let mut word = [0; 32];
            word[31] = u8::from(value);
            output.push(word);
        }
        WordToken::FixedArray | WordToken::Array | WordToken::Tuple => {
            return Err(UnsupportedCompound);
        }
    }
    Ok(())
}
