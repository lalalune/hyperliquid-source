//! AgentTracker.agent_to_user at 0x1e30f40. The two tuple members
//! have identical encodings but only the first participates in lookup.
use super::{element, open_array, pair, read_key, read_tracker, Error, Field, State, StateError};
use alloc::{collections::BTreeSet, vec::Vec};

pub type AgentToUser = Vec<([u8; 20], [u8; 20])>;

#[derive(Debug, PartialEq, Eq)]
pub enum ReverseError {
    Pair(Error),
    DuplicateAgent,
}

/// Read an ordered array of address pairs, stopping just past its close.
/// A repeated agent fails only after the whole pair has been accepted.
pub fn read_reverse(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
) -> Result<(AgentToUser, usize), ReverseError> {
    use ReverseError::Pair;
    let (mut pos, inner) = open_array(input, mode, depth).map_err(|e| Pair(Error::Open(e)))?;
    let mut agents = BTreeSet::new();
    let mut rows = Vec::new();
    while element(input, &mut pos, rows.is_empty()).map_err(|e| Pair(Error::Separator(e)))? {
        let (row, n) = pair(&input[pos..], mode, inner, scratch, |rest, _, buf| {
            let mut end = 0;
            let user = read_key(rest, &mut end, buf).map_err(Error::Key)?;
            Ok((user, end))
        })
        .map_err(Pair)?;
        if !agents.insert(row.0) {
            return Err(ReverseError::DuplicateAgent);
        }
        rows.push(row);
        pos += n;
    }
    Ok((rows, pos + 1))
}

#[derive(Debug, PartialEq, Eq)]
pub struct LinkedState {
    pub agent_to_user: AgentToUser,
    pub state: State,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LinkedError {
    Reverse(ReverseError),
    Tracker(StateError),
}

/// Consume the required reverse map in either representation. Only main
/// agents, extra agents and unknown members are passed to the sibling reader.
pub fn read_linked(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut sibling: impl FnMut(Option<Field>, &[u8], u8, u8) -> Option<usize>,
) -> Result<(LinkedState, usize), LinkedError> {
    let mut agent_to_user = Vec::new();
    let mut buf = Vec::new();
    let mut failure = None;
    let result = read_tracker(input, mode, depth, scratch, |field, rest, m, d| {
        if field != Some(Field::AgentToUser) {
            return sibling(field, rest, m, d);
        }
        match read_reverse(rest, m, d, &mut buf) {
            Ok((rows, n)) => {
                agent_to_user = rows;
                Some(n)
            }
            Err(e) => {
                failure = Some(e);
                None
            }
        }
    });
    if let Some(error) = failure {
        return Err(LinkedError::Reverse(error));
    }
    let (state, n) = result.map_err(LinkedError::Tracker)?;
    Ok((
        LinkedState {
            agent_to_user,
            state,
        },
        n,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn complete_pair_before_duplicate() {
        let a = "ab".repeat(20);
        for (tail, error) in [
            (format!(r#""{a}"]]"#), ReverseError::DuplicateAgent),
            (
                format!(r#""{a}""#),
                ReverseError::Pair(Error::ExpectedClose),
            ),
        ] {
            let input = format!(r#"[["{a}","{a}"],["0x{a}",{tail}"#);
            let result = read_reverse(input.as_bytes(), 0, 3, &mut Vec::new());
            assert_eq!(result, Err(error));
        }
    }
}
