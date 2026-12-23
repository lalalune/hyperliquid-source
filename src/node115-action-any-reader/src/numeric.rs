use super::{deserialize_any, finish, Outcome, ResultKind, VisitorKnob};

/// Argument passed to the numeric visitor. Preserve floating-point payloads,
/// including signalling NaNs and negative zero, without arithmetic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Number {
    F32Bits(u32),
    F64Bits(u64),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
}

/// Extend the opaque "any" call through the explicit-width number reads
/// in #115 helper 0x3475c70. For these tags the knob supplies the downstream
/// visitor's result. All other markers keep the original model's boundary.
pub fn deserialize_any_with_numbers(
    input: &[u8],
    peek: Option<(u8, u8)>,
    depth: u16,
    flag: u8,
    knob: VisitorKnob,
) -> (Outcome, Option<Number>) {
    let tag = peek.map(|p| p.0).or_else(|| input.first().copied());
    let Some(tag @ 0xca..=0xd3) = tag else {
        return (deserialize_any(input, peek, depth, flag, knob), None);
    };
    let start = usize::from(peek.is_none());
    let width = match tag {
        0xcc | 0xd0 => 1,
        0xcd | 0xd1 => 2,
        0xca | 0xce | 0xd2 => 4,
        _ => 8,
    };
    let end = start + width;
    let Some(bytes) = input.get(start..end) else {
        // The helper has its own static EOF descriptor and drains short reads.
        let error = ResultKind::Io {
            kind: 1,
            code: 0x646_22f0,
        };
        return (finish(error, input.len(), depth), None);
    };
    let bits = bytes.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b));
    let number = match tag {
        0xca => Number::F32Bits(bits as u32),
        0xcb => Number::F64Bits(bits),
        0xcc => Number::U8(bits as u8),
        0xcd => Number::U16(bits as u16),
        0xce => Number::U32(bits as u32),
        0xcf => Number::U64(bits),
        0xd0 => Number::I8(bits as i8),
        0xd1 => Number::I16(bits as i16),
        0xd2 => Number::I32(bits as i32),
        0xd3 => Number::I64(bits as i64),
        _ => unreachable!(),
    };
    let result = ResultKind::CalleeOut("any", knob.result);
    (finish(result, end, depth), Some(number))
}
