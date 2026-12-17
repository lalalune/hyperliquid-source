#![no_std]
use node115_elf_build_id::build_id;

/// Borrowed fields of an already selected .gnu_debugaltlink payload.
/// The caller resolves the filename separately from candidate validation.
#[derive(Debug, PartialEq, Eq)]
pub struct DebugAltLink<'a> {
    pub filename: &'a [u8],
    pub expected_id: &'a [u8],
}

impl<'a> DebugAltLink<'a> {
    /// Split at the first NUL. The suffix is binary, with no padding removal.
    pub fn parse(payload: &'a [u8]) -> Option<Self> {
        let end = payload.iter().position(|&byte| byte == 0)?;
        Some(Self {
            filename: &payload[..end],
            expected_id: &payload[end + 1..],
        })
    }

    /// Apply the comparison at #115 0x5c83ea9 to an already opened candidate.
    /// A missing note fails even if the expected ID is empty.
    pub fn matches_candidate(&self, file: &[u8], section_headers: &[[u8; 64]]) -> bool {
        build_id(file, section_headers) == Some(self.expected_id)
    }
}
