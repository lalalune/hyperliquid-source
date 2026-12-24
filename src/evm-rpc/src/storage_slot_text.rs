//! String arm of #115 JsonStorageKey: fixed 32-byte hex, then numeric U256.
//! VAs 0x2666d20, 0x21cf920, 0x21cfe10, 0x29fe3b0. This is an owned
//! value projection; native serde errors and non-string variants are excluded.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotTextError {
    InvalidDigit,
    Overflow,
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'z' => Some(byte - b'a' + 10),
        b'A'..=b'Z' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decode a string to the big-endian storage slot consumed by the read backend.
/// A 64-digit unprefixed string is attempted as hex before decimal. Numeric
/// prefixes accept either case; underscores do not consume digit positions.
/// Only unprefixed or `0x`-prefixed strings get the fixed-hex attempt:
/// radix-prefixed strings (`0b`/`0B`/`0o`/`0O`/`0X`) go straight to the
/// numeric parser, since `b`/`B` is a valid hex digit and a 64-character
/// binary index would otherwise be read as the fixed hex word `0x0b…`.
pub fn decode_storage_slot_text(text: &str) -> Result<[u8; 32], SlotTextError> {
    let bytes = text.as_bytes();
    let radix_prefixed = matches!(
        bytes.get(..2),
        Some(b"0b" | b"0B" | b"0o" | b"0O" | b"0X")
    );
    let fixed = bytes.strip_prefix(b"0x").unwrap_or(bytes);
    if !radix_prefixed && fixed.len() == 64 {
        let mut result = [0u8; 32];
        let mut valid = true;
        for (out, pair) in result.iter_mut().zip(fixed.chunks_exact(2)) {
            match (digit(pair[0]), digit(pair[1])) {
                (Some(a), Some(b)) if a < 16 && b < 16 => *out = (a << 4) | b,
                _ => {
                    valid = false;
                    break;
                }
            }
        }
        if valid {
            return Ok(result);
        }
    }
    let (radix, digits) = match bytes.get(..2) {
        Some(b"0x" | b"0X") => (16u8, &bytes[2..]),
        Some(b"0o" | b"0O") => (8, &bytes[2..]),
        Some(b"0b" | b"0B") => (2, &bytes[2..]),
        _ => (10, bytes),
    };
    let limbs = if radix == 10 {
        decimal(digits)?
    } else {
        power(digits, radix)?
    };
    let mut result = [0u8; 32];
    for (out, limb) in result.chunks_exact_mut(8).zip(limbs.iter().rev()) {
        out.copy_from_slice(&limb.to_be_bytes());
    }
    Ok(result)
}

// Reverse traversal preserves the target's invalid-digit/overflow precedence.
fn power(bytes: &[u8], radix: u8) -> Result<[u64; 4], SlotTextError> {
    let width = radix.trailing_zeros() as usize;
    let mut position = 0usize;
    let mut limbs = [0u64; 4];
    for &byte in bytes.iter().rev() {
        if byte == b'_' {
            continue;
        }
        let value = digit(byte)
            .filter(|&v| v < radix)
            .ok_or(SlotTextError::InvalidDigit)?;
        if position >= 256 {
            if value != 0 {
                return Err(SlotTextError::Overflow);
            }
        } else {
            let word = position / 64;
            let shift = position % 64;
            limbs[word] |= (value as u64) << shift;
            if shift + width > 64 {
                let carry = (value as u64) >> (64 - shift);
                if word == 3 {
                    if carry != 0 {
                        return Err(SlotTextError::Overflow);
                    }
                } else {
                    limbs[word + 1] |= carry;
                }
            }
        }
        // Beyond 256 only zero/underscore digits can succeed; saturation avoids
        // making the logical position depend on machine usize overflow.
        position = position.saturating_add(width);
    }
    Ok(limbs)
}

fn mul_add(limbs: &mut [u64; 4], multiplier: u64, addend: u64) -> Result<(), SlotTextError> {
    let mut carry = addend as u128;
    for limb in limbs {
        let product = (*limb as u128) * (multiplier as u128) + carry;
        *limb = product as u64;
        carry = product >> 64;
    }
    if carry == 0 {
        Ok(())
    } else {
        Err(SlotTextError::Overflow)
    }
}

// #115 commits 19-digit chunks, so an invalid byte in an incomplete final
// chunk precedes an overflow that would occur only when committing that chunk.
fn decimal(bytes: &[u8]) -> Result<[u64; 4], SlotTextError> {
    let mut limbs = [0u64; 4];
    let (mut chunk, mut count) = (0u64, 0u32);
    for &byte in bytes {
        if byte == b'_' {
            continue;
        }
        if !byte.is_ascii_digit() {
            return Err(SlotTextError::InvalidDigit);
        }
        chunk = chunk * 10 + u64::from(byte - b'0');
        count += 1;
        if count == 19 {
            mul_add(&mut limbs, 10u64.pow(19), chunk)?;
            chunk = 0;
            count = 0;
        }
    }
    if count != 0 {
        mul_add(&mut limbs, 10u64.pow(count), chunk)?;
    }
    Ok(limbs)
}

#[cfg(test)]
mod tests {
    use super::{decode_storage_slot_text, SlotTextError};

    #[test]
    fn binary_index_of_64_chars_decodes_as_binary_not_fixed_hex() {
        // "0b1" + 61 zeros is 64 characters naming binary 2^61; it must not
        // be read as the fixed hex word 0x0b1000…000.
        for prefix in ["0b", "0B"] {
            let text = format!("{prefix}1{}", "0".repeat(61));
            assert_eq!(text.len(), 64);
            let mut expected = [0u8; 32];
            expected[24] = 0x20; // 2^61 = 0x2000_0000_0000_0000
            assert_eq!(decode_storage_slot_text(&text), Ok(expected));
        }
    }

    #[test]
    fn binary_index_of_64_chars_with_invalid_digit_is_rejected() {
        // "0b2" + 61 zeros is not a binary number; it must not slip through
        // as the fixed hex word 0x0b2000…000.
        let text = format!("0b2{}", "0".repeat(61));
        assert_eq!(text.len(), 64);
        assert_eq!(
            decode_storage_slot_text(&text),
            Err(SlotTextError::InvalidDigit)
        );
    }

    #[test]
    fn unprefixed_and_0x_prefixed_64_digit_hex_slots_are_unchanged() {
        let digits = "ab".repeat(32);
        assert_eq!(decode_storage_slot_text(&digits), Ok([0xab; 32]));
        assert_eq!(
            decode_storage_slot_text(&format!("0x{digits}")),
            Ok([0xab; 32])
        );
        // A 0x-prefixed word whose digits start with "0b" is still hex.
        let word = format!("0x0b{}", "0".repeat(62));
        let mut expected = [0u8; 32];
        expected[0] = 0x0b;
        assert_eq!(decode_storage_slot_text(&word), Ok(expected));
    }

    #[test]
    fn shorter_radix_prefixed_indices_still_decode_numerically() {
        let mut expected = [0u8; 32];
        expected[31] = 5;
        assert_eq!(decode_storage_slot_text("0b101"), Ok(expected));
        assert_eq!(decode_storage_slot_text("0o5"), Ok(expected));
    }
}
