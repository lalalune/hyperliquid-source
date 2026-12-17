//! Main agent value passed back to the user pair at 0x1dd6bae.
use super::{element, read_key, removal_time, scan, skip, Output, Vec, Words};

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
    mut ignore: impl FnMut(&[u8], u8, u8) -> Option<usize>,
) -> Option<(MainAgent, usize)> {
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
        let valid_until = expiry(input, &mut pos, scratch)?;
        if !element(input, &mut pos, false).ok()? {
            return None;
        }
        let address = read_key(input, &mut pos, scratch).ok()?;
        skip(input, &mut pos);
        return (input.get(pos) == Some(&b']')).then_some((
            MainAgent {
                address,
                valid_until,
            },
            pos + 1,
        ));
    }
    if opener != b'{' {
        return None;
    }
    let mut address = None;
    let mut clock = None;
    loop {
        skip(input, &mut pos);
        let field = match quoted(input, &mut pos, scratch)? {
            b"a" | b"address" => Some(false),
            b"v" | b"validUntil" => Some(true),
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
            Some(false) if address.is_none() => {
                address = Some(read_key(input, &mut pos, scratch).ok()?)
            }
            Some(true) if clock.is_none() => clock = Some(expiry(input, &mut pos, scratch)?),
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
                    MainAgent {
                        address: address?,
                        valid_until: clock.flatten(),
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
