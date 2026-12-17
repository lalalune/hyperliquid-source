//! Unknown member values at 0x1ed15eb, 0x1f5379a and 0x1f5c6fb.
use super::{skip, Vec};

/// Callback for read_agent_tracker and its nested record readers. Consume
/// leading space and one ignored value. The caller checks the delimiter.
/// The native skipper maintains its own stack independent of record depth.
pub fn ignore_value(input: &[u8], _mode: u8, _depth: u8) -> Option<usize> {
    let mut stack = Vec::new();
    let mut pos = 0;
    loop {
        skip(input, &mut pos);
        match input.get(pos)? {
            b'[' | b'{' => {
                let close = if input[pos] == b'[' { b']' } else { b'}' };
                pos += 1;
                skip(input, &mut pos);
                if input.get(pos) != Some(&close) {
                    stack.push(close);
                    if close == b'}' {
                        member(input, &mut pos)?;
                    }
                    continue;
                }
                pos += 1;
            }
            b'"' => string(input, &mut pos)?,
            b'-' | b'0'..=b'9' => number(input, &mut pos)?,
            b'n' if input[pos..].starts_with(b"null") => pos += 4,
            b't' if input[pos..].starts_with(b"true") => pos += 4,
            b'f' if input[pos..].starts_with(b"false") => pos += 5,
            _ => return None,
        }
        while let Some(&close) = stack.last() {
            skip(input, &mut pos);
            let next = *input.get(pos)?;
            pos += 1;
            if next == close {
                stack.pop();
            } else if next == b',' {
                if close == b'}' {
                    skip(input, &mut pos);
                    member(input, &mut pos)?;
                }
                break;
            } else {
                return None;
            }
        }
        if stack.is_empty() {
            return Some(pos);
        }
    }
}

fn member(input: &[u8], pos: &mut usize) -> Option<()> {
    string(input, pos)?;
    skip(input, pos);
    if *input.get(*pos)? != b':' {
        return None;
    }
    *pos += 1;
    Some(())
}

// 0x5c56dd0 checks each escape in isolation. No decoded string is built.
fn string(input: &[u8], pos: &mut usize) -> Option<()> {
    if *input.get(*pos)? != b'"' {
        return None;
    }
    *pos += 1;
    loop {
        let byte = *input.get(*pos)?;
        *pos += 1;
        match byte {
            b'"' => return Some(()),
            0..=31 => return None,
            b'\\' => {
                let escape = *input.get(*pos)?;
                *pos += 1;
                match escape {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => (),
                    b'u' => {
                        let digits = input[*pos..].get(..4)?;
                        if !digits.iter().all(u8::is_ascii_hexdigit) {
                            return None;
                        }
                        *pos += 4;
                    }
                    _ => return None,
                }
            }
            _ => (),
        }
    }
}

fn digits(input: &[u8], pos: &mut usize) -> Option<()> {
    let start = *pos;
    while input.get(*pos).is_some_and(u8::is_ascii_digit) {
        *pos += 1;
    }
    (*pos > start).then_some(())
}

// 0x1d76510 checks the number spelling without accumulating a magnitude.
fn number(input: &[u8], pos: &mut usize) -> Option<()> {
    if input.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    if input.get(*pos) == Some(&b'0') {
        *pos += 1;
        if input.get(*pos).is_some_and(u8::is_ascii_digit) {
            return None;
        }
    } else {
        digits(input, pos)?;
    }
    if input.get(*pos) == Some(&b'.') {
        *pos += 1;
        digits(input, pos)?;
    }
    if matches!(input.get(*pos), Some(b'e' | b'E')) {
        *pos += 1;
        if matches!(input.get(*pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        digits(input, pos)?;
    }
    Some(())
}
