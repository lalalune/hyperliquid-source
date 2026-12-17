//! Pending agent removals in AgentTracker. The three comparison words
//! are the result of 0x26f99a0. See read_tracker for clock conversion.
use super::{element, open_array, skip, ArrayError, SequenceError};
use crate::quoted::{read_key, FieldError};
use alloc::{collections::BTreeSet, vec::Vec};
use core::num::NonZeroI32;
use node115_json_string_scanner::{scan, Output};

pub mod main_agent;
pub mod main_map;
pub mod reverse;

pub type Words = (NonZeroI32, u32, u32);
pub type Removal = ([u8; 20], Words);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Open(ArrayError),
    Separator(SequenceError),
    Missing(usize),
    Key(FieldError),
    ExpectedQuote,
    String(u64),
    Conversion,
    ExpectedClose,
    DuplicateUser,
}

// Both levels use a fixed two-element tuple with the same key reader.
fn pair<T>(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    value: impl FnOnce(&[u8], u8, &mut Vec<u8>) -> Result<(T, usize), Error>,
) -> Result<(([u8; 20], T), usize), Error> {
    let (mut pos, inner) = open_array(input, mode, depth).map_err(Error::Open)?;
    if !element(input, &mut pos, true).map_err(Error::Separator)? {
        return Err(Error::Missing(0));
    }
    let key = read_key(input, &mut pos, scratch).map_err(Error::Key)?;
    if !element(input, &mut pos, false).map_err(Error::Separator)? {
        return Err(Error::Missing(1));
    }
    let (item, n) = value(&input[pos..], inner, scratch)?;
    pos += n;
    skip(input, &mut pos);
    if input.get(pos) != Some(&b']') {
        return Err(Error::ExpectedClose);
    }
    Ok(((key, item), pos + 1))
}

/// Read the array prefix at 0x1e3c060. Equal pairs collapse. The first
/// comparison word is signed and zero is the absent-value niche.
pub fn read_set(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut convert: impl FnMut(&[u8]) -> Option<Words>,
) -> Result<(BTreeSet<Removal>, usize), Error> {
    let (mut pos, inner) = open_array(input, mode, depth).map_err(Error::Open)?;
    let mut set = BTreeSet::new();
    while element(input, &mut pos, set.is_empty()).map_err(Error::Separator)? {
        let (entry, n) = pair(&input[pos..], mode, inner, scratch, |text, _, buf| {
            if text.first() != Some(&b'"') {
                return Err(Error::ExpectedQuote);
            }
            buf.clear();
            let mut end = 1;
            let (Output::Borrowed(bytes) | Output::Scratch(bytes)) =
                scan(text, &mut end, buf).map_err(|e| Error::String(e.code))?;
            let words = convert(bytes).ok_or(Error::Conversion)?;
            Ok((words, end))
        })?;
        set.insert(entry);
        pos += n;
    }
    Ok((set, pos + 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn duplicate_and_escaped_values() {
        let key = "ab".repeat(20);
        let input = format!(r#" [ ["{key}","x"], ["0x{key}","\u0078"] ]!"#);
        let (set, n) = read_set(input.as_bytes(), 0, 3, &mut Vec::new(), |s| {
            (s == b"x").then_some((NonZeroI32::MIN, 0, 1))
        })
        .unwrap();
        assert_eq!(set.len(), 1);
        assert_eq!(set.first().unwrap().0, [0xab; 20]);
        assert_eq!(&input[n..], "!");
    }

    #[test]
    fn body_precedes_close() {
        for (input, error) in [
            ("[[]]", Error::Missing(0)),
            ("[[", Error::Separator(SequenceError::Exhausted)),
            ("[[0", Error::Key(FieldError::ExpectedQuote)),
        ] {
            assert_eq!(
                read_set(input.as_bytes(), 1, 0, &mut Vec::new(), |_| None),
                Err(error)
            );
        }
    }
}

pub type PendingMap = Vec<([u8; 20], BTreeSet<Removal>)>;

/// Preserve insertion order. A repeated user is an error even when
/// both removal sets are empty. The complete pair must succeed first.
pub fn read_map(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut convert: impl FnMut(&[u8]) -> Option<Words>,
) -> Result<(PendingMap, usize), Error> {
    let (mut pos, inner) = open_array(input, mode, depth).map_err(Error::Open)?;
    let mut users = BTreeSet::new();
    let mut rows = Vec::new();
    while element(input, &mut pos, rows.is_empty()).map_err(Error::Separator)? {
        let (row, n) = pair(&input[pos..], mode, inner, scratch, |rest, d, buf| {
            read_set(rest, mode, d, buf, &mut convert)
        })?;
        if !users.insert(row.0) {
            return Err(Error::DuplicateUser);
        }
        rows.push(row);
        pos += n;
    }
    Ok((rows, pos + 1))
}

use super::tracker::{read_object, Field, ObjectError};
use super::{read_positional_parent, ParentError, Record};

#[derive(Debug, PartialEq, Eq)]
pub struct State {
    pub nonces: Vec<Record>,
    pub pending: PendingMap,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StateError {
    Object(ObjectError),
    Positional(ParentError),
    Pending(Error),
}

/// Decode both AgentTracker representations. The sibling reader handles
/// the first three fields and unknown object members (None). As in
/// read_object, it consumes one complete value including leading whitespace.
pub fn read_state(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut sibling: impl FnMut(Option<Field>, &[u8], u8, u8) -> Option<usize>,
    mut convert: impl FnMut(&[u8]) -> Option<Words>,
) -> Result<(State, usize), StateError> {
    let mut start = 0;
    skip(input, &mut start);
    let mut pending = Vec::new();
    let mut failure = None;
    let mut buf = Vec::new();
    let mut dispatch = |field, rest: &[u8], m, d| {
        if field != Some(Field::PendingRemovals) {
            return sibling(field, rest, m, d);
        }
        match read_map(rest, m, d, &mut buf, &mut convert) {
            Ok((rows, n)) => {
                pending = rows;
                Some(n)
            }
            Err(e) => {
                failure = Some(e);
                None
            }
        }
    };
    let result = if input.get(start) == Some(&b'[') {
        read_positional_parent(input, mode, depth, scratch, |i, s, m, d| {
            let field = match i {
                0 => Field::MainAgent,
                1 => Field::ExtraAgents,
                2 => Field::AgentToUser,
                4 => Field::PendingRemovals,
                _ => unreachable!(),
            };
            dispatch(Some(field), s, m, d)
        })
        .map_err(StateError::Positional)
    } else {
        read_object(input, mode, depth, scratch, dispatch).map_err(StateError::Object)
    };
    if let Some(e) = failure {
        return Err(StateError::Pending(e));
    }
    let (nonces, n) = result?;
    Ok((State { nonces, pending }, n))
}

#[test]
fn duplicate_after_complete_pair() {
    use alloc::format;
    let key = "ab".repeat(20);
    for (tail, error) in [
        ("[]]", Error::DuplicateUser),
        ("[]", Error::ExpectedClose),
        ("[[]]", Error::Missing(0)),
    ] {
        let t = format!(r#"[["{key}",[]],["0x{key}",{tail}"#);
        assert_eq!(
            read_map(t.as_bytes(), 0, 8, &mut Vec::new(), |_| None),
            Err(error)
        );
    }
}

#[test]
fn both_tracker_forms() {
    use alloc::format;
    let key = "ab".repeat(20);
    let pending = format!(r#"[["{key}",[["{key}","x"]]]]"#);
    let nonces = format!(r#"[["{key}",[7,9]]]"#);
    for input in [
        format!(" [0,0,0,{nonces},{pending}]!"),
        format!(
            r#"{{"user_to_pending_agent_removals":{pending},"address_to_nonce_set":{nonces},"agent_to_user":0,"user_to_main_agent":0}}!"#
        ),
    ] {
        let (state, n) = read_state(
            input.as_bytes(),
            0,
            6,
            &mut Vec::new(),
            |_, s, _, _| s.starts_with(b"0").then_some(1),
            |s| (s == b"x").then_some((NonZeroI32::MIN, 1, 2)),
        )
        .unwrap();
        assert_eq!(&input[n..], "!");
        assert_eq!(state.nonces[0].values, [7, 9]);
        assert_eq!(
            state.pending[0].1.first().unwrap().1,
            (NonZeroI32::MIN, 1, 2)
        );
    }
}

/// The pending-removal visitor at 0x26f99a0 uses the same format item
/// range and zero-offset constructor as checkpoint clocks. Keep the
/// packed signed date and the leap-second fraction for set ordering.
pub fn removal_time(decoded: &[u8]) -> Option<Words> {
    let text = core::str::from_utf8(decoded).ok()?;
    let stamp = node115_checkpoint_clock_text::parse_checkpoint_clock(text)?;
    Some((
        NonZeroI32::new(stamp.date.packed)?,
        stamp.seconds_of_day,
        stamp.nanoseconds,
    ))
}

/// Read both tracker forms with concrete nonce and pending-removal values.
/// The sibling reader has the same contract as in read_state.
pub fn read_tracker(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    sibling: impl FnMut(Option<Field>, &[u8], u8, u8) -> Option<usize>,
) -> Result<(State, usize), StateError> {
    read_state(input, mode, depth, scratch, sibling, removal_time)
}

#[test]
fn pending_calendar_boundaries() {
    let (_, seconds, nanos) = removal_time(b"2000-2-29T23:59:60.1234567899").unwrap();
    assert_eq!((seconds, nanos), (86399, 1_123_456_789));
    for bad in [
        &b"1900-2-29T0:0:0"[..],
        b"2000-2-29T0:0:0Z",
        b"2000-2-29T0:0:0\xff",
        b"2000-2-29T0:0:0.",
    ] {
        assert_eq!(removal_time(bad), None);
    }
}
