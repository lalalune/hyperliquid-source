//! node/src/consensus/liner.rs: long hexadecimal strings of a logged value are abbreviated at any depth.
use indexmap::IndexMap;
use serde_json::Value;

/// 0x4ec7ff0, matched in RE-008-node115-consensus-liner-abbreviation-bytes. Repeated here because it is called.
fn abbreviate(s: String) -> String {
    if s.len() > 20 && s.starts_with("0x") {
        let a = s.floor_char_boundary(6);
        let mut b = s.len() - 4;
        while !s.is_char_boundary(b) {
            b += 1;
        }
        format!("{}..{}", &s[..a], &s[b..])
    } else {
        s
    }
}

/// 0x4ec7b10. The array collected in place is 0x5961e40, the loop that rebuilds an object is 0x543d7a0.
fn shorten(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(abbreviate(s)),
        Value::Array(rows) => Value::Array(rows.into_iter().map(shorten).collect()),
        Value::Object(rows) => Value::Object(rows.into_iter().map(|(name, value)| (abbreviate(name), shorten(value))).collect()),
        other => other,
    }
}

/// Stand-in for the two callers in #115.
pub fn line(value: Value) -> String { shorten(value).to_string() }

/// Stand-in for a second user of the untyped table constructor 0x4efeeb0 in this unit.
pub fn room(n: usize) -> IndexMap<u64, u64> { IndexMap::with_capacity(n) }
