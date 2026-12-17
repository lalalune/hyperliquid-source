//! user_to_main_agent array and its two AgentTracker callers.
use super::main_agent::{read_main_agent, MainAgent};
use super::reverse::{read_linked, LinkedError, LinkedState};
use super::{element, open_array, pair, BTreeSet, Error, Field, Vec};

pub type MainMap = Vec<([u8; 20], MainAgent)>;

/// Preserve insertion order. A failed value conversion or pair close
/// takes precedence over a repeated user at 0x2b5272e.
pub fn read_main_map(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut ignore: impl FnMut(&[u8], u8, u8) -> Option<usize>,
) -> Result<(MainMap, usize), Error> {
    let (mut pos, inner) = open_array(input, mode, depth).map_err(Error::Open)?;
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    while element(input, &mut pos, rows.is_empty()).map_err(Error::Separator)? {
        let (row, n) = pair(&input[pos..], mode, inner, scratch, |rest, d, buf| {
            read_main_agent(rest, mode, d, buf, &mut ignore).ok_or(Error::Conversion)
        })?;
        if !seen.insert(row.0) {
            return Err(Error::DuplicateUser);
        }
        rows.push(row);
        pos += n;
    }
    Ok((rows, pos + 1))
}

#[derive(Debug, PartialEq, Eq)]
pub struct AgentState {
    pub user_to_main_agent: MainMap,
    pub linked: LinkedState,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AgentError {
    Main(Error),
    Linked(LinkedError),
}

/// The remaining callback consumes extra agents (Some) and unknown
/// fields in the tracker or main agent (None), including leading space.
pub fn read_agents(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut sibling: impl FnMut(Option<Field>, &[u8], u8, u8) -> Option<usize>,
) -> Result<(AgentState, usize), AgentError> {
    let mut user_to_main_agent = Vec::new();
    let mut failure = None;
    let mut buf = Vec::new();
    let result = read_linked(input, mode, depth, scratch, |field, rest, m, d| {
        if field != Some(Field::MainAgent) {
            return sibling(field, rest, m, d);
        }
        match read_main_map(rest, m, d, &mut buf, |s, m, d| sibling(None, s, m, d)) {
            Ok((rows, n)) => {
                user_to_main_agent = rows;
                Some(n)
            }
            Err(e) => {
                failure = Some(e);
                None
            }
        }
    });
    if let Some(e) = failure {
        return Err(AgentError::Main(e));
    }
    let (linked, n) = result.map_err(AgentError::Linked)?;
    Ok((
        AgentState {
            user_to_main_agent,
            linked,
        },
        n,
    ))
}

#[test]
fn duplicate_waits_for_value_and_pair_close() {
    use alloc::format;
    let k = "ab".repeat(20);
    let v = format!(r#"[null,"{k}"]"#);
    for (end, err) in [
        (format!("{v}]]"), Error::DuplicateUser),
        (v.clone(), Error::ExpectedClose),
        ("{}]]".into(), Error::Conversion),
    ] {
        let s = format!(r#"[["{k}",{v}],["0x{k}",{end}"#);
        assert_eq!(
            read_main_map(s.as_bytes(), 0, 4, &mut Vec::new(), |_, _, _| None),
            Err(err)
        );
    }
}
