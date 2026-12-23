//! Fractional path of the raw-array number reader at #115 VA 0x16ffdb9.
use super::{number, Item};

#[derive(Debug, PartialEq)]
pub enum Decimal {
    Complete(Item),
    /// Invalid fractional digit, located through min(cursor + 1, length).
    /// Also used for a second digit after a leading zero in read_number.
    CurrentError(u8),
    /// Location uses the consumed prefix only.
    PeekError(u8),
    /// The marker remains unread. Discarded digits select a different helper.
    Exponent {
        magnitude: u64,
        scale: i32,
        discarded: bool,
    },
}

/// Resume Integer::Decimal with the point still at the cursor.
pub fn fraction(rest: &mut &[u8], positive: bool, magnitude: u64) -> Decimal {
    fraction_at(rest, positive, magnitude, 0)
}

fn fraction_at(rest: &mut &[u8], positive: bool, mut magnitude: u64, mut scale: i32) -> Decimal {
    assert_eq!(rest.first(), Some(&b'.'));
    *rest = &rest[1..];
    match rest.first() {
        None => return Decimal::CurrentError(5),
        Some(b'0'..=b'9') => {}
        _ => return Decimal::CurrentError(13),
    }
    let mut discarded = false;
    while let Some(&digit @ b'0'..=b'9') = rest.first() {
        *rest = &rest[1..];
        if discarded {
            continue;
        }
        match magnitude
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(digit - b'0')))
        {
            Some(next) => {
                magnitude = next;
                scale = scale.checked_sub(1).expect("fraction scale underflow");
            }
            None => discarded = true,
        }
    }
    if matches!(rest.first(), Some(b'e' | b'E')) {
        return Decimal::Exponent {
            magnitude,
            scale,
            discarded,
        };
    }
    scaled(positive, magnitude, scale)
}

fn scaled(positive: bool, magnitude: u64, mut scale: i32) -> Decimal {
    let mut value = magnitude as f64;
    while scale < -308 && value != 0.0 {
        value /= 1e308;
        scale += 308;
    }
    if value != 0.0 {
        if scale < 0 {
            value /= POWERS[scale.unsigned_abs() as usize];
        } else if scale > 308 {
            return Decimal::PeekError(14);
        } else {
            value *= POWERS[scale as usize];
            if value.is_infinite() {
                return Decimal::PeekError(14);
            }
        }
    }
    let signed = if positive { value } else { -value };
    Decimal::Complete(number(0, signed.to_bits()))
}

// Round each mathematical power once, independently of the preceding entry.
const POWERS: [f64; 309] = [
    1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18, 1e19, 1e20, 1e21, 1e22, 1e23, 1e24, 1e25, 1e26, 1e27, 1e28, 1e29, 1e30, 1e31, 1e32,
    1e33, 1e34, 1e35, 1e36, 1e37, 1e38, 1e39, 1e40, 1e41, 1e42, 1e43, 1e44, 1e45, 1e46, 1e47, 1e48,
    1e49, 1e50, 1e51, 1e52, 1e53, 1e54, 1e55, 1e56, 1e57, 1e58, 1e59, 1e60, 1e61, 1e62, 1e63, 1e64,
    1e65, 1e66, 1e67, 1e68, 1e69, 1e70, 1e71, 1e72, 1e73, 1e74, 1e75, 1e76, 1e77, 1e78, 1e79, 1e80,
    1e81, 1e82, 1e83, 1e84, 1e85, 1e86, 1e87, 1e88, 1e89, 1e90, 1e91, 1e92, 1e93, 1e94, 1e95, 1e96,
    1e97, 1e98, 1e99, 1e100, 1e101, 1e102, 1e103, 1e104, 1e105, 1e106, 1e107, 1e108, 1e109, 1e110,
    1e111, 1e112, 1e113, 1e114, 1e115, 1e116, 1e117, 1e118, 1e119, 1e120, 1e121, 1e122, 1e123,
    1e124, 1e125, 1e126, 1e127, 1e128, 1e129, 1e130, 1e131, 1e132, 1e133, 1e134, 1e135, 1e136,
    1e137, 1e138, 1e139, 1e140, 1e141, 1e142, 1e143, 1e144, 1e145, 1e146, 1e147, 1e148, 1e149,
    1e150, 1e151, 1e152, 1e153, 1e154, 1e155, 1e156, 1e157, 1e158, 1e159, 1e160, 1e161, 1e162,
    1e163, 1e164, 1e165, 1e166, 1e167, 1e168, 1e169, 1e170, 1e171, 1e172, 1e173, 1e174, 1e175,
    1e176, 1e177, 1e178, 1e179, 1e180, 1e181, 1e182, 1e183, 1e184, 1e185, 1e186, 1e187, 1e188,
    1e189, 1e190, 1e191, 1e192, 1e193, 1e194, 1e195, 1e196, 1e197, 1e198, 1e199, 1e200, 1e201,
    1e202, 1e203, 1e204, 1e205, 1e206, 1e207, 1e208, 1e209, 1e210, 1e211, 1e212, 1e213, 1e214,
    1e215, 1e216, 1e217, 1e218, 1e219, 1e220, 1e221, 1e222, 1e223, 1e224, 1e225, 1e226, 1e227,
    1e228, 1e229, 1e230, 1e231, 1e232, 1e233, 1e234, 1e235, 1e236, 1e237, 1e238, 1e239, 1e240,
    1e241, 1e242, 1e243, 1e244, 1e245, 1e246, 1e247, 1e248, 1e249, 1e250, 1e251, 1e252, 1e253,
    1e254, 1e255, 1e256, 1e257, 1e258, 1e259, 1e260, 1e261, 1e262, 1e263, 1e264, 1e265, 1e266,
    1e267, 1e268, 1e269, 1e270, 1e271, 1e272, 1e273, 1e274, 1e275, 1e276, 1e277, 1e278, 1e279,
    1e280, 1e281, 1e282, 1e283, 1e284, 1e285, 1e286, 1e287, 1e288, 1e289, 1e290, 1e291, 1e292,
    1e293, 1e294, 1e295, 1e296, 1e297, 1e298, 1e299, 1e300, 1e301, 1e302, 1e303, 1e304, 1e305,
    1e306, 1e307, 1e308,
];

/// Resume Integer::Exponent (scale zero) or Decimal::Exponent (retained
/// scale). Both target parsers consume the marker and the first candidate
/// digit even when that byte is invalid.
pub fn exponent(rest: &mut &[u8], positive: bool, magnitude: u64, scale: i32) -> Decimal {
    assert!(matches!(rest.first(), Some(b'e' | b'E')));
    *rest = &rest[1..];
    let subtract = rest.first() == Some(&b'-');
    if matches!(rest.first(), Some(b'+' | b'-')) {
        *rest = &rest[1..];
    }
    let Some((&first, tail)) = rest.split_first() else {
        return Decimal::PeekError(5);
    };
    *rest = tail;
    if !first.is_ascii_digit() {
        return Decimal::PeekError(13);
    }
    let mut power = i32::from(first - b'0');
    while let Some(&digit @ b'0'..=b'9') = rest.first() {
        *rest = &rest[1..];
        let Some(next) = power
            .checked_mul(10)
            .and_then(|v| v.checked_add(i32::from(digit - b'0')))
        else {
            // At 0x5c525c0 a positive overflow with nonzero significand
            // reports immediately. Zero and underflow drain the digit run.
            if !subtract && magnitude != 0 {
                return Decimal::PeekError(14);
            }
            while matches!(rest.first(), Some(b'0'..=b'9')) {
                *rest = &rest[1..];
            }
            return scaled(positive, 0, 0);
        };
        power = next;
    }
    let combined = if subtract {
        scale.saturating_sub(power)
    } else {
        scale.saturating_add(power)
    };
    scaled(positive, magnitude, combined)
}

/// Finish a Step::Number, including the long-number continuation at
/// 0x5c51b90. Only complete values and errors escape this reader.
pub fn read_number(rest: &mut &[u8], positive: bool) -> Decimal {
    use super::Integer;
    let (magnitude, scale) = match super::integer(rest, positive) {
        Integer::Complete(item) => return Decimal::Complete(item),
        // Integer names describe the parser action. Decimal variants
        // follow the fraction and exponent exits. Match by helper VA.
        Integer::CurrentError(code) => return Decimal::PeekError(code), // 0x17009c0
        Integer::PeekError(code) => return Decimal::CurrentError(code), // 0x16ffc80
        Integer::Decimal(n) | Integer::Exponent(n) => (n, 0),
        Integer::Overflow(n) => {
            // The digit that failed accumulation contributes to the scale.
            let mut skipped = 0i32;
            while matches!(rest.first(), Some(b'0'..=b'9')) {
                *rest = &rest[1..];
                skipped = skipped.checked_add(1).expect("integer scale overflow");
            }
            (n, skipped)
        }
    };
    match rest.first() {
        Some(b'.') => match fraction_at(rest, positive, magnitude, scale) {
            Decimal::Exponent {
                magnitude, scale, ..
            } => exponent(rest, positive, magnitude, scale),
            result => result,
        },
        Some(b'e' | b'E') => exponent(rest, positive, magnitude, scale),
        _ => scaled(positive, magnitude, scale),
    }
}

/// Active fields of the 40-byte syntax error constructed at 0x5c54800.
#[derive(Debug, PartialEq)]
pub struct NumberError {
    pub code: u8,
    pub line: usize,
    pub column: usize,
}

impl NumberError {
    /// The inactive payload words in the supplied slot are unspecified.
    pub fn write(&self, slot: &mut [u8; 40]) {
        slot[..8].copy_from_slice(&u64::from(self.code).to_le_bytes());
        slot[24..32].copy_from_slice(&(self.line as u64).to_le_bytes());
        slot[32..].copy_from_slice(&(self.column as u64).to_le_bytes());
    }
}

/// Resume Step::Number at the absolute byte cursor after any minus.
/// Report a position in the full input without consuming a peeked byte.
pub fn read_positioned(
    input: &[u8],
    cursor: &mut usize,
    positive: bool,
) -> Result<Item, NumberError> {
    let mut rest = &input[*cursor..];
    let result = read_number(&mut rest, positive);
    *cursor = input.len() - rest.len();
    let (code, end) = match result {
        Decimal::Complete(item) => return Ok(item),
        Decimal::CurrentError(code) => (code, (*cursor + 1).min(input.len())),
        Decimal::PeekError(code) => (code, *cursor),
        Decimal::Exponent { .. } => unreachable!("read_number finishes exponents"),
    };
    let mut line = 1;
    let mut column = 0;
    for &byte in &input[..end] {
        if byte == b'\n' {
            line += 1;
            column = 0;
        } else {
            column += 1;
        }
    }
    Err(NumberError { code, line, column })
}
