//! Main and extra agent records at 0x1f5c340 and 0x1f53530.
use super::{element, read_key, removal_time, scan, skip, Output, Vec, Words};
use alloc::string::String;

#[derive(Debug, PartialEq, Eq)]
pub struct MainAgent {
    pub address: [u8; 20],
    pub valid_until: Option<Words>,
}

fn quoted<'a>(input: &'a [u8], pos: &mut usize, buf: &'a mut Vec<u8>) -> Option<&'a [u8]> {
    if input.get(*pos) != Some(&b'"') {
        return None;
    }
    *pos += 1;
    buf.clear();
    let (Output::Borrowed(bytes) | Output::Scratch(bytes)) = scan(input, pos, buf).ok()?;
    Some(bytes)
}

// Outer None means a malformed value. The clock's zero date represents null.
fn expiry(input: &[u8], pos: &mut usize, buf: &mut Vec<u8>) -> Option<Option<Words>> {
    if input[*pos..].starts_with(b"null") {
        *pos += 4;
        Some(None)
    } else {
        removal_time(quoted(input, pos, buf)?).map(Some)
    }
}

/// Return the decoded prefix and consumed length on success. For an
/// unknown member, ignore must consume one value after the colon,
/// including leading whitespace, or fail. It receives the inner depth.
pub fn read_main_agent(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    ignore: impl FnMut(&[u8], u8, u8) -> Option<usize>,
) -> Option<(MainAgent, usize)> {
    let (record, n) = record::<false>(input, mode, depth, scratch, ignore)?;
    Some((record.agent, n))
}

#[derive(Debug, PartialEq, Eq)]
pub struct ExtraAgent {
    pub name: String,
    pub agent: MainAgent,
}

/// Decode the vector prefix read by 0x1e30a60. Even identical records
/// append separate entries. Unknown members use the main agent contract.
pub fn read_extra_list(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut ignore: impl FnMut(&[u8], u8, u8) -> Option<usize>,
) -> Option<(Vec<ExtraAgent>, usize)> {
    let (mut pos, inner) = super::open_array(input, mode, depth).ok()?;
    let mut rows = Vec::new();
    while element(input, &mut pos, rows.is_empty()).ok()? {
        let (item, n) = record::<true>(&input[pos..], mode, inner, scratch, &mut ignore)?;
        rows.push(item);
        pos += n;
    }
    Some((rows, pos + 1))
}

fn name_string(input: &[u8], pos: &mut usize, scratch: &mut Vec<u8>) -> Option<String> {
    core::str::from_utf8(quoted(input, pos, scratch)?)
        .ok()
        .map(String::from)
}

fn record<const EXTRA: bool>(
    input: &[u8],
    mode: u8,
    depth: u8,
    scratch: &mut Vec<u8>,
    mut ignore: impl FnMut(&[u8], u8, u8) -> Option<usize>,
) -> Option<(ExtraAgent, usize)> {
    let mut pos = 0;
    skip(input, &mut pos);
    let inner = if mode == 0 {
        depth.checked_sub(1).filter(|d| *d != 0)?
    } else {
        depth
    };
    let opener = *input.get(pos)?;
    pos += 1;
    if opener == b'[' {
        if !element(input, &mut pos, true).ok()? {
            return None;
        }
        let name = if EXTRA {
            let name = name_string(input, &mut pos, scratch)?;
            if !element(input, &mut pos, false).ok()? {
                return None;
            }
            name
        } else {
            String::new()
        };
        let valid_until = expiry(input, &mut pos, scratch)?;
        if !element(input, &mut pos, false).ok()? {
            return None;
        }
        let address = read_key(input, &mut pos, scratch).ok()?;
        skip(input, &mut pos);
        return (input.get(pos) == Some(&b']')).then_some((
            ExtraAgent {
                name,
                agent: MainAgent {
                    address,
                    valid_until,
                },
            },
            pos + 1,
        ));
    }
    if opener != b'{' {
        return None;
    }
    enum Field {
        Address,
        Clock,
        Name,
    }
    let mut name = None;
    let mut address = None;
    let mut clock = None;
    loop {
        skip(input, &mut pos);
        let field = match quoted(input, &mut pos, scratch)? {
            b"a" | b"address" => Some(Field::Address),
            b"v" | b"validUntil" => Some(Field::Clock),
            b"n" | b"name" if EXTRA => Some(Field::Name),
            _ => None,
        };
        skip(input, &mut pos);
        if input.get(pos) != Some(&b':') {
            return None;
        }
        pos += 1;
        let start = pos;
        skip(input, &mut pos);
        match field {
            Some(Field::Address) if address.is_none() => {
                address = Some(read_key(input, &mut pos, scratch).ok()?)
            }
            Some(Field::Clock) if clock.is_none() => {
                clock = Some(expiry(input, &mut pos, scratch)?)
            }
            Some(Field::Name) if name.is_none() => {
                name = Some(name_string(input, &mut pos, scratch)?)
            }
            Some(_) => return None,
            None => {
                let n = ignore(&input[start..], mode, inner)?;
                if n <= pos - start || n > input.len() - start {
                    return None;
                }
                pos = start + n;
            }
        }
        skip(input, &mut pos);
        match input.get(pos)? {
            b'}' => {
                return Some((
                    ExtraAgent {
                        name: name.unwrap_or_default(),
                        agent: MainAgent {
                            address: address?,
                            valid_until: clock.flatten(),
                        },
                    },
                    pos + 1,
                ))
            }
            b',' => pos += 1,
            _ => return None,
        }
    }
}

#[test]
fn null_is_present_for_duplicate_check() {
    let parse = |s: &[u8]| read_main_agent(s, 0, 2, &mut Vec::new(), |_, _, _| None);
    let value = br#"{"a":"0000000000000000000000000000000000000000","v":null}"#;
    assert_eq!(parse(value).unwrap().0.valid_until, None);
    assert!(parse(
        br#"{"a":"0000000000000000000000000000000000000000","v":null,"validUntil":null}"#
    )
    .is_none());
}

#[test]
fn empty_name_counts_as_present() {
    let parse = |s: &[u8]| read_extra_list(s, 0, 3, &mut Vec::new(), |_, _, _| None);
    let one = br#"[{"a":"0000000000000000000000000000000000000000"}]"#;
    assert_eq!(parse(one).unwrap().0[0].name, "");
    assert!(
        parse(br#"[{"n":"","name":"","a":"0000000000000000000000000000000000000000"}]"#).is_none()
    );
    assert!(parse(br#"[[null,"0000000000000000000000000000000000000000"]]"#).is_none());
}

#[test]
fn main_name_remains_unknown() {
    let input = br#"{"name":0,"a":"0000000000000000000000000000000000000000"}"#;
    assert_eq!(
        read_main_agent(input, 0, 2, &mut Vec::new(), |s, _, _| s
            .starts_with(b"0")
            .then_some(1))
        .unwrap()
        .1,
        input.len()
    );
}
