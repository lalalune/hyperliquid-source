//! Logical collection built at 0x2b54560, projected in insertion order.
use crate::tuple::{read_tuple, skip, Record, TupleError};
use alloc::{collections::BTreeSet, vec::Vec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceError {
    Exhausted,
    ExpectedComma,
    MissingAfterComma,
    TrailingComma,
    Tuple(TupleError),
    DuplicateKey,
}

/// Start inside the array, with the caller's current depth and first-item
/// flag. Success leaves the outer ']' unconsumed. A false first flag requires
/// a comma before any new item. The local collection always starts empty.
/// As for read_tuple, allocation and normal helper returns are assumed.
pub fn read_sequence_body(
    input: &[u8],
    mode: u8,
    depth: u8,
    mut first: bool,
    scratch: &mut Vec<u8>,
) -> Result<(Vec<Record>, usize), SequenceError> {
    use SequenceError::*;
    let mut pos = 0;
    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    loop {
        skip(input, &mut pos);
        match input.get(pos) {
            None => return Err(Exhausted),
            Some(b']') => return Ok((records, pos)),
            _ if first => first = false,
            Some(b',') => {
                pos += 1;
                skip(input, &mut pos);
                match input.get(pos) {
                    None => return Err(MissingAfterComma),
                    Some(b']') => return Err(TrailingComma),
                    _ => {}
                }
            }
            _ => return Err(ExpectedComma),
        }
        let (record, consumed) = read_tuple(&input[pos..], mode, depth, scratch).map_err(Tuple)?;
        if !seen.insert(record.key) {
            return Err(DuplicateKey);
        }
        records.push(record);
        pos += consumed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tuple::Failure;
    use alloc::format;
    use SequenceError::*;

    #[test]
    fn sequence_boundaries_and_order() {
        let parse = |s: &str, first| read_sequence_body(s.as_bytes(), 0, 3, first, &mut Vec::new());
        assert_eq!(parse(" \t]suffix", true), Ok((Vec::new(), 2)));
        let item = r#"["ffffffffffffffffffffffffffffffffffffffff",[1]]"#;
        let tail = r#"["0000000000000000000000000000000000000000",[]]"#;
        let body = format!("{item} ,\n{tail} ]end");
        let (items, n) = parse(&body, true).unwrap();
        assert_eq!(&body[n..], "]end");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].key, [255; 20]);
        assert_eq!(items[0].values, [1]);
        assert_eq!(items[1].key, [0; 20]);
        assert!(items[1].values.is_empty());
        assert_eq!(parse(&format!(",{body}"), false).unwrap(), (items, n + 1));
        assert_eq!(parse(item, false), Err(ExpectedComma));
        assert_eq!(parse(item, true), Err(Exhausted));
        assert_eq!(parse(&format!("{item}, "), true), Err(MissingAfterComma));
        assert_eq!(parse(&format!("{item}, ]"), true), Err(TrailingComma));
    }

    #[test]
    fn equality_after_conversion_and_only_after_complete_tuple() {
        let parse = |key: &str, list: &str| {
            let s = format!(r#"["0000000000000000000000000000000000000000",[]],["{key}",{list}]]"#);
            read_sequence_body(s.as_bytes(), 0, 3, true, &mut Vec::new())
        };
        let alias = " ".repeat(40);
        assert_eq!(parse(&alias, "[5]"), Err(DuplicateKey));
        assert_eq!(
            parse(&alias, "[5,5]"),
            Err(Tuple(TupleError::List(Failure::OrderingInvariant)))
        );
        assert_eq!(parse(&alias, "[],3"), Err(Tuple(TupleError::ExpectedClose)));
        assert_eq!(
            parse(&format!("0x\\u0030{}", "0".repeat(39)), "[]"),
            Err(DuplicateKey)
        );
    }
}
