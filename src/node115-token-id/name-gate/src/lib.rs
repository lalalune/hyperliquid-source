#![forbid(unsafe_code)]
//! Name projection used by the registration scan at 0x3d2a6b0.
//! Construct from known names only. Opaque words stand for unexamined fields.
//! This is not a decoder for captured memory.

use node115_token_id::{RegisterError, TokenIds, TokenSpec, ID_LEN};

/// The caller advances by 0x158 bytes per record. The scan reads a pointer at
/// +0x38 and a byte length at +0x40. Ownership of the native bytes is unknown.
#[repr(C)]
pub struct TokenNameRecord<'a> {
    before: [u64; 7],
    name: &'a str,
    after: [u64; 34],
}

impl<'a> TokenNameRecord<'a> {
    pub fn new(name: &'a str) -> Self {
        Self {
            before: [0; 7],
            name,
            after: [0; 34],
        }
    }
}

/// Consume through the first equal name, or to the end if there is no match.
#[inline(never)]
pub fn has_token_name(records: &mut std::slice::Iter<'_, TokenNameRecord<'_>>, name: &str) -> bool {
    records.any(|record| record.name == name)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NameGateError {
    DuplicateName,
    Registry(RegisterError),
}

impl NameGateError {
    pub fn message(&self) -> &'static str {
        match self {
            Self::DuplicateName => "duplicate token names not currently allowed",
            Self::Registry(err) => err.message(),
        }
    }
}

/// Start at 0x3c48ec1 after earlier spec and deployer checks. Supply the
/// current record slice and raw state byte at +0x358. The record count
/// supplies the index. Only the id set is updated on success.
pub fn register_with_names(
    ids: &mut TokenIds,
    spec: &TokenSpec<'_>,
    records: &[TokenNameRecord<'_>],
    state_358: u8,
) -> Result<[u8; ID_LEN], NameGateError> {
    if state_358 == 0 && has_token_name(&mut records.iter(), spec.name) {
        return Err(NameGateError::DuplicateName);
    }
    ids.register(spec, records.len() as u64)
        .map_err(NameGateError::Registry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_stride_and_field() {
        assert_eq!(std::mem::size_of::<TokenNameRecord>(), 0x158);
        assert_eq!(std::mem::offset_of!(TokenNameRecord, name), 0x38);
    }

    #[test]
    fn scan_consumes_through_first_exact_match() {
        let rows = ["AA", "ABx", "AB", "AB", "é", ""].map(TokenNameRecord::new);
        let mut iter = rows.iter();
        for (needle, remaining) in [("AB", 3), ("AB", 2), ("é", 1), ("", 0)] {
            assert!(has_token_name(&mut iter, needle));
            assert_eq!(iter.len(), remaining);
        }
        assert!(!has_token_name(&mut iter, ""));
        for miss in ["ab", "A", "AB\0", "e\u{301}"] {
            let mut iter = rows.iter();
            assert!(!has_token_name(&mut iter, miss));
            assert_eq!(iter.len(), 0);
        }
    }
}

pub mod policy;
