//! Arithmetic projection of #115 0x2c70c1b through the tag store at 0x2c70ca6.

type Word = [u8; 32];

fn widen(value: u64) -> Word {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&value.to_le_bytes());
    bytes
}

fn checked_add(mut left: Word, right: Word) -> Option<Word> {
    let mut carry = false;
    for (dst, src) in left.chunks_exact_mut(8).zip(right.chunks_exact(8)) {
        let a = u64::from_le_bytes((&*dst).try_into().unwrap());
        let b = u64::from_le_bytes(src.try_into().unwrap());
        let (sum, next) = a.carrying_add(b, carry);
        dst.copy_from_slice(&sum.to_le_bytes());
        carry = next;
    }
    (!carry).then_some(left)
}

/// Compute (first + increment + second) - debit_a - debit_b - debit_c.
/// All words are unsigned little-endian. Each intermediate must fit in 256
/// bits, even if a later debit would cancel an overflow. None models tag 0
/// only. The accompanying native bytes are not a result on that path.
pub fn checked_residual(
    first: Word,
    increment: u64,
    second: Word,
    debit_a: u64,
    debit_b: u64,
    debit_c: Word,
) -> Option<Word> {
    let mut value = checked_add(checked_add(first, widen(increment))?, second)?;
    for right in [widen(debit_a), widen(debit_b), debit_c] {
        let mut out = [0; 33];
        super::subtract(&mut value, &right, &mut out);
        if out[32] != 0 {
            return None;
        }
    }
    Some(value)
}
