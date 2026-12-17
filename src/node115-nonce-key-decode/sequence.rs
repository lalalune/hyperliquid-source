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

// 0x1dbe700 leaves both the value and the end marker for its caller.
fn element(input: &[u8], pos: &mut usize, first: bool) -> Result<bool, SequenceError> {
    use SequenceError::*;
    skip(input, pos);
    match input.get(*pos) {
        None => Err(Exhausted),
        Some(b']') => Ok(false),
        _ if first => Ok(true),
        Some(b',') => {
            *pos += 1;
            skip(input, pos);
            match input.get(*pos) {
                None => Err(MissingAfterComma),
                Some(b']') => Err(TrailingComma),
                _ => Ok(true),
            }
        }
        _ => Err(ExpectedComma),
    }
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
        if !element(input, &mut pos, first)? {
            return Ok((records, pos));
        }
        first = false;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrayError {
    Exhausted,
    ExpectedOpen,
    DepthZero,
    DepthOne,
    Body(SequenceError),
}

fn open_array(input: &[u8], mode: u8, depth: u8) -> Result<(usize, u8), ArrayError> {
    use ArrayError::*;
    let mut pos = 0;
    skip(input, &mut pos);
    match input.get(pos) {
        None => return Err(Exhausted),
        Some(b'[') => pos += 1,
        _ => return Err(ExpectedOpen),
    }
    let inner = match (mode, depth) {
        (0, 0) => return Err(DepthZero),
        (0, 1) => return Err(DepthOne),
        (0, n) => n - 1,
        _ => depth,
    };
    Ok((pos, inner))
}

/// Decode one outer array prefix (0x1e2e860), including leading whitespace
/// and the closing bracket. Depth is measured before the opener. The return
/// projects only records and successful consumption, not error cursor effects.
/// DepthZero represents the native checked-subtraction failure.
pub fn read_array(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
) -> Result<(Vec<Record>, usize), ArrayError> {
    let (pos, inner) = open_array(input, mode, depth)?;
    // Body errors take precedence over any secondary close error.
    let (records, end) =
        read_sequence_body(&input[pos..], mode, inner, true, scratch).map_err(ArrayError::Body)?;
    // The only successful exit of the body leaves ']' under the cursor.
    debug_assert_eq!(input[pos + end], b']');
    Ok((records, pos + end + 1))
}

#[cfg(test)]
mod array_tests {
    use super::*;
    use ArrayError::*;

    #[test]
    fn array_prefix_and_failure_precedence() {
        let parse = |s: &str, depth| read_array(s.as_bytes(), 0, depth, &mut Vec::new());
        assert_eq!(parse(" \r", 0), Err(Exhausted));
        assert_eq!(parse("{}", 0), Err(ExpectedOpen));
        assert_eq!(parse("[", 0), Err(DepthZero));
        assert_eq!(parse("[", 1), Err(DepthOne));
        assert_eq!(parse("[", 2), Err(Body(SequenceError::Exhausted)));
        assert_eq!(parse(" \n[\t] tail", 2), Ok((Vec::new(), 5)));
        let item = r#"["0000000000000000000000000000000000000000",[1,7]]"#;
        let input = alloc::format!("[{item} ]tail");
        let (records, end) = parse(&input, 4).unwrap();
        assert_eq!(records[0].values, [1, 7]);
        assert_eq!(&input[end..], "tail");
        assert_eq!(
            parse(&alloc::format!("[{item},{item},]"), 4),
            Err(Body(SequenceError::DuplicateKey))
        );
    }
}

/// State of the selected object member in 0x1ed1180. An explicit empty
/// collection still marks this field as seen.
#[derive(Debug, Default)]
pub struct NonceField(Option<Vec<Record>>);

#[derive(Debug, PartialEq, Eq)]
pub enum MemberError {
    Name(u64),
    DuplicateField,
    ExhaustedBeforeColon,
    ExpectedColon,
    Value(ArrayError),
}

impl NonceField {
    /// Start immediately after the opening name quote, at object-interior
    /// depth. Some(n) consumes the name through the array close. None leaves
    /// other members to the caller using the original slice. Scratch may
    /// change on any path. A failed value never commits records.
    pub fn read_member(
        &mut self,
        input: &[u8],
        mode: u8,
        depth: u8,
        scratch: &mut Vec<u8>,
    ) -> Result<Option<usize>, MemberError> {
        use node115_json_string_scanner::{scan, Output};
        use MemberError::*;
        let mut pos = 0;
        scratch.clear();
        let (Output::Borrowed(name) | Output::Scratch(name)) =
            scan(input, &mut pos, scratch).map_err(|err| Name(err.code))?;
        if name != b"address_to_nonce_set" {
            return Ok(None);
        }
        if self.0.is_some() {
            return Err(DuplicateField);
        }
        skip(input, &mut pos);
        match input.get(pos) {
            None => return Err(ExhaustedBeforeColon),
            Some(b':') => pos += 1,
            _ => return Err(ExpectedColon),
        }
        let (records, consumed) = read_array(&input[pos..], mode, depth, scratch).map_err(Value)?;
        self.0 = Some(records);
        Ok(Some(pos + consumed))
    }

    /// Logical records at successful object finalization.
    pub fn into_records(self) -> Vec<Record> {
        self.0.unwrap_or_default()
    }
}

#[cfg(test)]
mod member_tests {
    use super::*;
    use MemberError::*;

    #[test]
    fn selected_field_dispatch_and_commit() {
        let mut field = NonceField::default();
        let mut scratch = alloc::vec![17];
        let mut read = |s: &str| field.read_member(s.as_bytes(), 0, 4, &mut scratch);
        assert!(matches!(read(r#"address\q""#), Err(Name(_))));
        assert_eq!(read(r#"user_to_extra_agents":[]"#), Ok(None));
        assert_eq!(read(r#"address_to_nonce_set" "#), Err(ExhaustedBeforeColon));
        assert_eq!(read(r#"address_to_nonce_set"="#), Err(ExpectedColon));
        assert_eq!(
            read(r#"address_to_nonce_set":"#),
            Err(Value(ArrayError::Exhausted))
        );
        let input = r#"address_to_\u006eonce_set" : [["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",[1,9]]],next"#;
        let end = read(input).unwrap().unwrap();
        assert_eq!(&input[end..], ",next");
        assert_eq!(read(r#"address_to_nonce_set""#), Err(DuplicateField));
        let records = field.into_records();
        assert_eq!(records[0].key, [170; 20]);
        assert_eq!(records[0].values, [1, 9]);
    }

    #[test]
    fn empty_value_still_blocks_duplicate() {
        let mut field = NonceField::default();
        let mut scratch = Vec::new();
        assert!(NonceField::default().into_records().is_empty());
        assert_eq!(
            field.read_member(br#"address_to_nonce_set":[]"#, 0, 2, &mut scratch),
            Ok(Some(24))
        );
        assert_eq!(
            field.read_member(br#"address_to_nonce_\u0073et":null"#, 0, 2, &mut scratch),
            Err(DuplicateField)
        );
        assert!(field.into_records().is_empty());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionalError {
    Separator(SequenceError),
    Value(ArrayError),
}

/// Decode slot 3 at 0x1ed23fa after three successful sibling values.
/// Input starts before its separator, depth is inside the parent array.
/// Return the logical collection and bytes consumed, leaving the next
/// separator or parent close to the caller. An omitted slot defaults empty.
pub fn read_positional_nonce(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
) -> Result<(Vec<Record>, usize), PositionalError> {
    let mut pos = 0;
    if !element(input, &mut pos, false).map_err(PositionalError::Separator)? {
        return Ok((Vec::new(), pos));
    }
    let (records, n) =
        read_array(&input[pos..], mode, depth, scratch).map_err(PositionalError::Value)?;
    Ok((records, pos + n))
}

#[test]
fn positional_nonce_boundaries() {
    use PositionalError::*;
    let parse = |s: &[u8], depth| read_positional_nonce(s, 0, depth, &mut Vec::new());
    assert_eq!(parse(b" \t]tail", 1), Ok((Vec::new(), 2)));
    assert_eq!(parse(b", []]", 1), Err(Value(ArrayError::DepthOne)));
    assert_eq!(parse(b", []]", 2), Ok((Vec::new(), 4)));
    assert_eq!(
        parse(b", \r]", 2),
        Err(Separator(SequenceError::TrailingComma))
    );
    assert_eq!(
        parse(b", ", 2),
        Err(Separator(SequenceError::MissingAfterComma))
    );
    let input = br#", [["0000000000000000000000000000000000000001",[7,8]]] ,{}]"#;
    let (records, n) = parse(input, 4).unwrap();
    assert_eq!(&input[n..], b" ,{}]");
    assert_eq!(records[0].key[19], 1);
    assert_eq!(records[0].values, [7, 8]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentError {
    Open(ArrayError),
    Separator(usize, SequenceError),
    Missing(usize),
    Sibling(usize),
    Nonce(ArrayError),
    Exhausted,
    TrailingComma,
    ExtraData,
}

/// Project the nonce collection from the array branch of 0x1ed1180.
/// Supply the other field readers by zero-based slot (0, 1, 2, 4).
/// Each receives the value prefix, mode and remaining depth, returning
/// a positive consumed length on success or None on failure. Effects of
/// sibling readers and error cursors are outside this projection.
/// Success includes the parent close and leaves any suffix untouched.
pub fn read_positional_parent(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut sibling: impl FnMut(usize, &[u8], u8, u8) -> Option<usize>,
) -> Result<(Vec<Record>, usize), ParentError> {
    use ParentError::*;
    let (mut pos, inner) = open_array(input, mode, depth).map_err(Open)?;
    let mut read = |slot, pos: &mut usize| {
        if !element(input, pos, slot == 0).map_err(|e| Separator(slot, e))? {
            return match slot {
                1 | 4 => Ok(()),
                _ => Err(Missing(slot)),
            };
        }
        let rest = &input[*pos..];
        let n = sibling(slot, rest, mode, inner)
            .filter(|&n| n != 0 && n <= rest.len())
            .ok_or(Sibling(slot))?;
        *pos += n;
        Ok(())
    };
    for slot in 0..3 {
        read(slot, &mut pos)?;
    }
    let (records, n) =
        read_positional_nonce(&input[pos..], mode, inner, scratch).map_err(|e| match e {
            PositionalError::Separator(e) => Separator(3, e),
            PositionalError::Value(e) => Nonce(e),
        })?;
    pos += n;
    read(4, &mut pos)?;

    // 0x1d77cf0 checks for a trailing comma separately from extra data.
    skip(input, &mut pos);
    match input.get(pos) {
        None => Err(Exhausted),
        Some(b']') => Ok((records, pos + 1)),
        Some(b',') => {
            pos += 1;
            skip(input, &mut pos);
            if input.get(pos) == Some(&b']') {
                Err(TrailingComma)
            } else {
                Err(ExtraData)
            }
        }
        _ => Err(ExtraData),
    }
}

#[test]
fn positional_parent_paths() {
    use ParentError::*;
    let parse = |s: &[u8], depth| {
        read_positional_parent(s, 0, depth, &mut Vec::new(), |slot, x, mode, left| {
            assert_eq!((mode, left), (0, depth - 1));
            (x[0] == b'0' + slot as u8).then_some(1)
        })
    };
    assert_eq!(parse(b"[]", 2), Err(Missing(0)));
    assert_eq!(parse(b"[0]", 2), Err(Missing(2)));
    assert_eq!(parse(b"[0,1]", 2), Err(Missing(2)));
    assert_eq!(parse(b"[0,1,2]", 2), Ok((Vec::new(), 7)));
    assert_eq!(parse(b"[0,1,2,[]]", 2), Err(Nonce(ArrayError::DepthOne)));
    assert_eq!(parse(b"[0,1,2,[],X,", 3), Err(Sibling(4)));
    assert_eq!(parse(b"[0,1,2,[],4, ]", 3), Err(TrailingComma));
    assert_eq!(parse(b"[0,1,2,[],4,", 3), Err(ExtraData));
    assert_eq!(parse(b"[0,1,2,[],4", 3), Err(Exhausted));
    assert_eq!(parse(b"[0,1,2,[],4,5]", 3), Err(ExtraData));
    let input = br#" [0,1,2,[["0000000000000000000000000000000000000000",[1,9]]],4 ]tail"#;
    let (records, n) = parse(input, 5).unwrap();
    assert_eq!(records[0].values, [1, 9]);
    assert_eq!(&input[n..], b"tail");
}

pub mod pending;
pub mod tracker;
