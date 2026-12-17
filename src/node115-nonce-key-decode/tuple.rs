//! One present element of the sequence at 0x1ddf3b0.
use crate::quoted::{read_key, FieldError};
use alloc::vec::Vec;
use node115_nonce_text::decode_nonce_text;
pub use node115_nonce_text::Failure;

#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    pub key: [u8; 20],
    pub values: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TupleError {
    ExpectedOpen,
    DepthZero,
    DepthOne,
    Missing(usize),
    Separator,
    Key(FieldError),
    List(Failure),
    ExpectedClose,
}

pub(super) fn skip(input: &[u8], pos: &mut usize) {
    while matches!(input.get(*pos), Some(9 | 10 | 13 | 32)) {
        *pos += 1;
    }
}

/// Returns the record and consumed prefix length. Failure categories include
/// invariant and host failures, without promising a native normal return.
/// Depth is measured before the tuple opener. Scratch can be reused.
pub fn read_tuple(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
) -> Result<(Record, usize), TupleError> {
    use TupleError::*;
    let mut pos = 0;
    skip(input, &mut pos);
    if input.get(pos) != Some(&b'[') {
        return Err(ExpectedOpen);
    }
    let inner = match (mode, depth) {
        (0, 0) => return Err(DepthZero),
        (0, 1) => return Err(DepthOne),
        (0, n) => n - 1,
        _ => depth,
    };
    pos += 1;
    skip(input, &mut pos);
    match input.get(pos) {
        None => return Err(Separator),
        Some(b']') => return Err(Missing(0)),
        _ => {}
    }
    let key = read_key(input, &mut pos, scratch).map_err(Key)?;
    skip(input, &mut pos);
    match input.get(pos) {
        Some(b']') => return Err(Missing(1)),
        Some(b',') => pos += 1,
        _ => return Err(Separator),
    }
    skip(input, &mut pos);
    if matches!(input.get(pos), None | Some(b']')) {
        return Err(Separator);
    }
    let list = decode_nonce_text(&input[pos..], mode, inner).map_err(List)?;
    pos += list.consumed;
    skip(input, &mut pos);
    if input.get(pos) != Some(&b']') {
        return Err(ExpectedClose);
    }
    Ok((
        Record {
            key,
            values: list.values,
        },
        pos + 1,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use TupleError::*;

    #[test]
    fn decoded_key_and_list_leave_suffix() {
        let input = b" \n[\t\"0x\\u0061b12345678901234567890123456789012345678\" , [0,18446744073709551615]\r]tail";
        let (item, n) = read_tuple(input, 0, 3, &mut Vec::new()).unwrap();
        assert_eq!(item.key[0], 0xab);
        assert_eq!(item.key[19], 0x78);
        assert_eq!(item.values, [0, u64::MAX]);
        assert_eq!(&input[n..], b"tail");
    }

    #[test]
    fn field_and_closer_precedence() {
        let parse = |s: &[u8]| read_tuple(s, 0, 3, &mut Vec::new()).unwrap_err();
        assert_eq!(parse(b"[ ]"), Missing(0));
        assert!(matches!(parse(b"[\"\""), Key(FieldError::Conversion(_))));
        for (tail, error) in [
            (&b"]"[..], Missing(1)),
            (b", ]", Separator),
            (b" []]", Separator),
            (b",[2,2],", List(Failure::OrderingInvariant)),
            (b",[2,2,]]", List(Failure::NotAdmitted)),
            (b",[18446744073709551616]]", List(Failure::NotAdmitted)),
            (b",[],0]", ExpectedClose),
            (b",[]", ExpectedClose),
        ] {
            let mut input = b"[\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"".to_vec();
            input.extend_from_slice(tail);
            assert_eq!(parse(&input), error);
        }
    }
}
