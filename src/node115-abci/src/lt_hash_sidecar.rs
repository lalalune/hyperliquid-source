//! Field framing for the persisted lt_hashes.json object. A quoted native
//! hash contains arbitrary octets, including structural punctuation.
use crate::lt_hash::{LT_HASH_BYTES, LtHash};
use node115_json_string_scanner::{Output, scan, scan_bytes};

fn whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\r' | b'\n' | b'\t')
}

fn trim_start(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if !whitespace(first) {
            break;
        }
        bytes = rest;
    }
    bytes
}

// Scan a single member value, leaving the comma or closing object brace.
// Count nested objects/arrays, and skip delimiters inside quoted byte strings.
fn member_end(bytes: &[u8]) -> Option<usize> {
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'{' | b'[' => depth += 1,
                b',' | b'}' if depth == 0 => return Some(index),
                b'}' | b']' => depth = depth.checked_sub(1)?,
                _ => (),
            }
        }
    }
    None
}

fn member<'a>(object: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut rest = trim_start(object).strip_prefix(b"{")?;
    loop {
        rest = trim_start(rest).strip_prefix(b"\"")?;
        let mut cursor = 0;
        let mut scratch = Vec::new();
        let (Output::Borrowed(key) | Output::Scratch(key)) =
            scan(rest, &mut cursor, &mut scratch).ok()?;
        rest = trim_start(&rest[cursor..]).strip_prefix(b":")?;
        rest = trim_start(rest);
        let end = member_end(rest)?;
        if key == name {
            let value = &rest[..end];
            let last = value.iter().rposition(|&b| !whitespace(b))?;
            return Some(&value[..=last]);
        }
        rest = rest[end..].strip_prefix(b",")?;
    }
}

fn decimal<T: std::str::FromStr>(bytes: &[u8]) -> Option<T> {
    if bytes.is_empty()
        || (bytes.len() > 1 && bytes[0] == b'0')
        || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

pub(crate) fn parse_section(sidecar: &[u8], key: &[u8]) -> Option<LtHash> {
    let object = member(sidecar, key)?;
    Some(LtHash {
        n_elements: decimal(member(object, b"n_elements")?)?,
        n_bytes: decimal(member(object, b"n_bytes")?)?,
        hash: hash_bytes(member(object, b"hash")?)?,
    })
}

fn hash_bytes(value: &[u8]) -> Option<[u8; LT_HASH_BYTES]> {
    if value.first() == Some(&b'"') {
        let mut scratch = Vec::new();
        let mut cursor = 1;
        let (Output::Borrowed(decoded) | Output::Scratch(decoded)) =
            scan_bytes(value, &mut cursor, &mut scratch).ok()?;
        if cursor != value.len() {
            return None;
        }
        if let Ok(native) = decoded.try_into() {
            return Some(native);
        }
        // The local writer predates the native reader and emits literal 0x + hex.
        let hex = value.strip_prefix(b"\"0x")?.strip_suffix(b"\"")?;
        if hex.len() != LT_HASH_BYTES * 2 {
            return None;
        }
        let mut result = [0; LT_HASH_BYTES];
        for (out, pair) in result.iter_mut().zip(hex.chunks_exact(2)) {
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            *out = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        return Some(result);
    }
    let mut bytes = value
        .strip_prefix(b"[")?
        .strip_suffix(b"]")?
        .split(|&b| b == b',');
    let mut result = [0; LT_HASH_BYTES];
    for out in &mut result {
        let digits = trim_start(bytes.next()?);
        let end = digits.iter().rposition(|&b| !whitespace(b))?;
        *out = decimal(&digits[..=end])?;
    }
    bytes.next().is_none().then_some(result)
}
