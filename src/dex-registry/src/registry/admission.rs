//! RegisterAsset preflight at 0x447d760, as called from 0x38b405f.
use super::{asset::AssetMetadata, oracle::Clearinghouse};

#[derive(Clone, Copy, Debug)]
pub struct Admission<'a> {
    /// Text displayed through the pointer at selected +0x4a0, before ':'.
    pub prefix: &'a str,
    /// Bytes at the caller's R9 and R9+1.
    pub require_flag: bool,
    pub kind: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdmissionError {
    UntrackedLimit,
    TrackedLimit,
    CrossMargin,
    NameLength,
    Prefix,
    SuffixLength,
    Character,
    UnknownName(Vec<u8>),
    /// Outside the four observed table entries. No target rejection inferred.
    UnsupportedKind(u8),
    /// Checked representation of either lookup arithmetic panic.
    IndexOverflow,
}

impl AdmissionError {
    pub fn tag(&self) -> Option<u16> {
        use AdmissionError::*;
        Some(match self {
            UntrackedLimit => 0x155,
            TrackedLimit | CrossMargin | SuffixLength | Character => 0xf0,
            NameLength => 0x158,
            Prefix => 0x156,
            UnknownName(_) => 0x68,
            UnsupportedKind(_) | IndexOverflow => return None,
        })
    }
}

impl Clearinghouse<AssetMetadata> {
    /// Return the R8/R9 pair passed to 0x446bf60. The caller's parameter
    /// pointer survives in R15 on the untracked path. Use an opaque token
    /// for it because the second word is ignored when the first is zero.
    pub fn check_asset(
        &self,
        main: &Self,
        rules: Admission<'_>,
        name: &[u8],
        flag: u8,
        params_token: u64,
    ) -> Result<[u64; 2], AdmissionError> {
        use AdmissionError::*;
        let count = self.metadata.records.len();
        if self.tracked.is_none() {
            return if count < 10_000 {
                Ok([0, params_token])
            } else {
                Err(UntrackedLimit)
            };
        }
        let limit = [15, 100, 100, 150]
            .get(usize::from(rules.kind))
            .ok_or(UnsupportedKind(rules.kind))?;
        if count >= *limit {
            return Err(TrackedLimit);
        }
        if rules.require_flag && flag == 0 {
            return Err(CrossMargin);
        }
        if name.len() > 100 {
            return Err(NameLength);
        }
        let suffix = name
            .strip_prefix(rules.prefix.as_bytes())
            .and_then(|s| s.strip_prefix(b":"))
            .ok_or(Prefix)?;
        if !(1..=9).contains(&suffix.len()) {
            return Err(SuffixLength);
        }
        if !suffix
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return Err(Character);
        }
        if self.overrides.is_none() {
            return Ok([0, suffix.len() as u64]);
        }

        // 0x421a8b0 checks arithmetic before comparing each row. An empty
        // vector skips multiplication, and an early match skips later rows.
        for (i, row) in main.metadata.records.iter().enumerate() {
            let id = (main.metadata.pdi.0 as u64)
                .checked_mul(10_000)
                .and_then(|base| base.checked_add(i as u64))
                .ok_or(IndexOverflow)?;
            if row.name == suffix {
                return Ok([1, id]);
            }
        }
        Err(UnknownName(suffix.to_vec()))
    }
}
