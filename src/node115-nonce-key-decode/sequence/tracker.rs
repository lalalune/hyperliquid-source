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
