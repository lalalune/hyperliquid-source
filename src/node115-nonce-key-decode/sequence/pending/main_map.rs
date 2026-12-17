//! User-indexed main and extra agents in both AgentTracker forms.
use super::main_agent::{read_extra_list, read_main_agent, ExtraAgent, MainAgent};
use super::reverse::{read_linked, LinkedError, LinkedState};
use super::{element, open_array, pair, BTreeSet, Error, Field, Vec};

type UserMap<T> = Vec<([u8; 20], T)>;
pub type MainMap = UserMap<MainAgent>;
pub type ExtraMap = UserMap<Vec<ExtraAgent>>;

/// Preserve insertion order. A failed value conversion or pair close
/// takes precedence over a repeated user at 0x2b5272e.
pub fn read_main_map(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut ignore: impl FnMut(&[u8], u8, u8) -> Option<usize>,
) -> Result<(MainMap, usize), Error> {
    user_map(input, mode, depth, scratch, |rest, d, buf| {
        read_main_agent(rest, mode, d, buf, &mut ignore)
    })
}

/// 0x2b56ae0 rejects an occupied key even if its prior vector was empty.
pub fn read_extra_map(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut ignore: impl FnMut(&[u8], u8, u8) -> Option<usize>,
) -> Result<(ExtraMap, usize), Error> {
    user_map(input, mode, depth, scratch, |rest, d, buf| {
        read_extra_list(rest, mode, d, buf, &mut ignore)
    })
}

fn user_map<T>(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut decode: impl FnMut(&[u8], u8, &mut Vec<u8>) -> Option<(T, usize)>,
) -> Result<(UserMap<T>, usize), Error> {
    let (mut pos, inner) = open_array(input, mode, depth).map_err(Error::Open)?;
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    while element(input, &mut pos, rows.is_empty()).map_err(Error::Separator)? {
        let (row, n) = pair(&input[pos..], mode, inner, scratch, |rest, d, buf| {
            decode(rest, d, buf).ok_or(Error::Conversion)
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

#[derive(Debug, PartialEq, Eq)]
pub struct Tracker {
    pub user_to_extra_agents: ExtraMap,
    pub agents: AgentState,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TrackerError {
    Extra(Error),
    Agents(AgentError),
}

/// Read all five known AgentTracker members. Only unknown object fields
/// are delegated. The callback consumes one value including leading space.
pub fn read_agent_tracker(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut ignore: impl FnMut(&[u8], u8, u8) -> Option<usize>,
) -> Result<(Tracker, usize), TrackerError> {
    let mut extras = Ok(Vec::new());
    let mut buf = Vec::new();
    let result = read_agents(
        input,
        mode,
        depth,
        scratch,
        |field, rest, m, d| match field {
            None => ignore(rest, m, d),
            Some(Field::ExtraAgents) => match read_extra_map(rest, m, d, &mut buf, &mut ignore) {
                Ok((rows, n)) => {
                    extras = Ok(rows);
                    Some(n)
                }
                Err(err) => {
                    extras = Err(err);
                    None
                }
            },
            Some(_) => None,
        },
    );
    let user_to_extra_agents = extras.map_err(TrackerError::Extra)?;
    let (agents, n) = result.map_err(TrackerError::Agents)?;
    Ok((
        Tracker {
            user_to_extra_agents,
            agents,
        },
        n,
    ))
}

#[test]
fn empty_vector_is_an_occupied_key_after_pair_close() {
    use alloc::format;
    let k = "cd".repeat(20);
    for (end, err) in [
        ("[]]]", Error::DuplicateUser),
        ("[]", Error::ExpectedClose),
        ("[{}]]]", Error::Conversion),
    ] {
        let s = format!(r#"[["{k}",[]],["0x{k}",{end}"#);
        assert_eq!(
            read_extra_map(s.as_bytes(), 0, 5, &mut Vec::new(), |_, _, _| None),
            Err(err)
        );
    }
}

#[test]
fn omitted_extra_map_defaults_to_empty() {
    let input = br#"{"user_to_main_agent":[],"agent_to_user":[]}"#;
    let (tracker, n) = read_agent_tracker(input, 0, 3, &mut Vec::new(), |_, _, _| None).unwrap();
    assert_eq!(n, input.len());
    assert!(tracker.user_to_extra_agents.is_empty());
}
