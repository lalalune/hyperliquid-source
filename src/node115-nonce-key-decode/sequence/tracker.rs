//! AgentTracker object branch of 0x1ed1180, with positional identities.
use super::{skip, MemberError};
use alloc::vec::Vec;
use node115_json_string_scanner::{scan, Output};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Field {
    MainAgent = 0,
    ExtraAgents = 1,
    AgentToUser = 2,
    NonceSet = 3,
    PendingRemovals = 4,
}

/// Start after the opening quote. Return the positional identity (None for
/// ignored names) and offset just after ':'. Only successful value reads
/// should set bits in seen, indexed by Field. Unknown names never collide.
pub fn read_header(
    input: &[u8],
    seen: u8,
    scratch: &mut Vec<u8>,
) -> Result<(Option<Field>, usize), MemberError> {
    use Field::*;
    use MemberError::*;
    scratch.clear();
    let mut pos = 0;
    let (Output::Borrowed(name) | Output::Scratch(name)) =
        scan(input, &mut pos, scratch).map_err(|e| Name(e.code))?;
    let field = match name {
        b"user_to_main_agent" => Some(MainAgent),
        b"user_to_extra_agents" => Some(ExtraAgents),
        b"agent_to_user" => Some(AgentToUser),
        b"address_to_nonce_set" => Some(NonceSet),
        b"user_to_pending_agent_removals" => Some(PendingRemovals),
        _ => None,
    };
    if field.is_some_and(|f| seen & (1 << f as u8) != 0) {
        return Err(DuplicateField);
    }
    skip(input, &mut pos);
    match input.get(pos) {
        Some(b':') => Ok((field, pos + 1)),
        None => Err(ExhaustedBeforeColon),
        _ => Err(ExpectedColon),
    }
}

#[test]
fn header_contract() {
    let mut scratch = Vec::new();
    let mut parse = |x: &[u8], mask| read_header(x, mask, &mut scratch);
    let x = br#"user_to_pending_agent_removal\u0073"  : []"#;
    assert_eq!(
        parse(x, 15),
        Ok((Some(Field::PendingRemovals), x.len() - 3))
    );
    assert_eq!(
        parse(&x[..x.len() - 4], 16),
        Err(MemberError::DuplicateField)
    );
    assert_eq!(parse(b"other\" :", 255), Ok((None, 8)));
    assert_eq!(
        parse(b"other\" ", 0),
        Err(MemberError::ExhaustedBeforeColon)
    );
    assert!(matches!(parse(b"bad\\x\"", 0), Err(MemberError::Name(_))));
}

#[derive(Debug, PartialEq, Eq)]
pub enum ObjectError {
    Exhausted,
    ExpectedObject,
    DepthZero,
    DepthOne,
    ExhaustedInObject,
    ExpectedKey,
    ExpectedComma,
    ExhaustedAfterComma,
    TrailingComma,
    Header(MemberError),
    Payload(Option<Field>),
    Nonce(super::ArrayError),
    Missing(Field),
}

/// Read an AgentTracker object prefix and retain only its nonce records.
/// The callback handles sibling fields and ignored values (None). It gets
/// the slice just after the colon, mode and interior depth and must consume
/// one complete value including its leading whitespace. Return None on
/// failure. Error cursors and native cleanup effects are not projected.
pub fn read_object(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut value: impl FnMut(Option<Field>, &[u8], u8, u8) -> Option<usize>,
) -> Result<(Vec<super::Record>, usize), ObjectError> {
    use ObjectError::*;
    let mut pos = 0;
    skip(input, &mut pos);
    match input.get(pos) {
        None => return Err(Exhausted),
        Some(b'{') => pos += 1,
        _ => return Err(ExpectedObject),
    }
    let inner = match (mode, depth) {
        (0, 0) => return Err(DepthZero),
        (0, 1) => return Err(DepthOne),
        (0, n) => n - 1,
        _ => depth,
    };
    let mut records = Vec::new();
    let mut seen = 0;
    let mut first = true;
    loop {
        skip(input, &mut pos);
        match input.get(pos) {
            None => return Err(ExhaustedInObject),
            Some(b'}') => break,
            _ if first => first = false,
            Some(b',') => {
                pos += 1;
                skip(input, &mut pos);
                match input.get(pos) {
                    None => return Err(ExhaustedAfterComma),
                    Some(b'}') => return Err(TrailingComma),
                    _ => (),
                }
            }
            _ => return Err(ExpectedComma),
        }
        if input[pos] != b'"' {
            return Err(ExpectedKey);
        }
        pos += 1;
        let (field, n) = read_header(&input[pos..], seen, scratch).map_err(Header)?;
        pos += n;
        let rest = &input[pos..];
        if field == Some(Field::NonceSet) {
            let (rows, n) = super::read_array(rest, mode, inner, scratch).map_err(Nonce)?;
            records = rows;
            pos += n;
        } else {
            pos += value(field, rest, mode, inner)
                .filter(|&n| n != 0 && n <= rest.len())
                .ok_or(Payload(field))?;
        }
        if let Some(k) = field {
            seen |= 1 << k as u8;
        }
    }
    for field in [Field::MainAgent, Field::AgentToUser] {
        if seen & (1 << field as u8) == 0 {
            return Err(Missing(field));
        }
    }
    Ok((records, pos + 1))
}

#[test]
fn object_contract() {
    use ObjectError::*;
    let parse = |x: &[u8], depth| {
        read_object(x, 0, depth, &mut Vec::new(), |_, s, m, d| {
            assert_eq!((m, d), (0, depth - 1));
            s.starts_with(b"0").then_some(1)
        })
    };
    assert_eq!(parse(b"{", 0), Err(DepthZero));
    assert_eq!(parse(b"{", 1), Err(DepthOne));
    assert_eq!(
        parse(br#"{"user_to_main_agent":0}"#, 2),
        Err(Missing(Field::AgentToUser))
    );
    assert_eq!(
        parse(br#"{"x":0,"x":0}"#, 2),
        Err(Missing(Field::MainAgent))
    );
    assert_eq!(parse(br#"{"x":1,}"#, 2), Err(Payload(None)));
    assert_eq!(
        parse(br#"{"address_to_nonce_set":[],}"#, 2),
        Err(Nonce(super::ArrayError::DepthOne))
    );
    assert_eq!(
        parse(
            br#"{"address_to_nonce_set":[], "address_to_nonce_se\u0074"}"#,
            3
        ),
        Err(Header(MemberError::DuplicateField))
    );
    let x=br#" {"agent_to_user":0,"address_to_nonce_set": [["0000000000000000000000000000000000000000",[2,4]]],"user_to_main_agent":0 }tail"#;
    let (rows, end) = parse(x, 5).unwrap();
    assert_eq!(rows[0].values, [2, 4]);
    assert_eq!(&x[end..], b"tail");
}

mod ignored;
pub use ignored::ignore_value;
