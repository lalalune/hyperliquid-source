//! RegisterAsset preflight at 0x447d760, as called from 0x38b405f.
use super::{asset::AssetMetadata, oracle::Clearinghouse};

#[derive(Clone, Copy, Debug)]
pub struct Admission<'a> {
    /// Standalone prefix. Registry registration reads the selected HIP-3
    /// schema instead, including while a new pair is staged.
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

const MAX_SUFFIX_BYTES: usize = 9;

impl AdmissionError {
    /// Owned String at output +8 for the four 0xf0 branches of 0x447d760.
    /// Other tags have distinct payloads, even when they carry text.
    pub fn owned_message(&self) -> Option<String> {
        Some(match self {
            Self::TrackedLimit => "Too many assets in perp dex".to_owned(),
            Self::CrossMargin => "cross margin not supported".to_owned(),
            Self::SuffixLength => {
                format!("asset name must be between 1 and {MAX_SUFFIX_BYTES} characters")
            }
            Self::Character => {
                "asset name only accepts upper case characters and digits".to_owned()
            }
            _ => return None,
        })
    }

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

impl<M: std::borrow::Borrow<AssetMetadata>> Clearinghouse<M> {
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
        let count = self.metadata.borrow().records.len();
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
        if !(1..=MAX_SUFFIX_BYTES).contains(&suffix.len()) {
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
        let assets = main.metadata.borrow();
        for (i, row) in assets.records.iter().enumerate() {
            let id = (assets.pdi.0 as u64)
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

use super::{
    asset::{AssetFailure, AssetRecord},
    oracle::{AppendError, OracleStep},
    RegistrationAssetStep,
};

#[derive(Debug, PartialEq, Eq)]
pub enum RegistrationFailure {
    Admission(AdmissionError),
    Metadata(AssetFailure<u16>),
}

/// The same input block is checked at 0x38b405f and copied at 0x38b41bc.
/// Retain a single immutable view through both phases.
pub struct AssetRequest<'a> {
    pub rules: Admission<'a>,
    pub record: &'a AssetRecord,
    pub value: &'a str,
    pub stamp: [u8; 12],
}

struct RequestCheck<'a> {
    rules: Admission<'a>,
    record: &'a AssetRecord,
}

impl<M: std::borrow::Borrow<AssetMetadata>> super::oracle::AssetCheck<M, RegistrationFailure>
    for RequestCheck<'_>
{
    fn validate(
        &mut self,
        selected: &Clearinghouse<M>,
        main: &Clearinghouse<M>,
        prefix: Option<&str>,
    ) -> Result<[u64; 2], RegistrationFailure> {
        let rules = Admission {
            prefix: prefix.unwrap_or(self.rules.prefix),
            ..self.rules
        };
        selected
            .check_asset(main, rules, &self.record.name, self.record.flag, 0)
            .map_err(RegistrationFailure::Admission)
    }
}

impl<'a> AssetRequest<'a> {
    /// Snapshot the registration fields read together at #115 0x2c46bc7.
    /// A truncated exchange view has no projection. The native code
    /// assumes a complete object. Registry steps supply the live prefix.
    pub fn from_exchange(
        exchange: &[u8],
        prefix: &'a str,
        record: &'a AssetRecord,
        value: &'a str,
    ) -> Option<Self> {
        Some(Self {
            rules: Admission {
                require_flag: *exchange.get(0x42ae)? != 0,
                kind: *exchange.get(0xb9a)?,
                prefix,
            },
            record,
            value,
            stamp: exchange.get(0x60..0x6c)?.try_into().ok()?,
        })
    }

    /// Adapt a text request for DexRegistry::register_after_stake. The
    /// untracked pointer token is unused by the oracle and represented by zero.
    pub fn step(
        self,
        mut contains_key: impl FnMut(u32) -> bool + 'a,
        mut exact: impl FnMut(&str) -> Option<[u8; 16]> + 'a,
        mut binary: impl FnMut(u64) -> Option<[u8; 16]> + 'a,
    ) -> impl RegistrationAssetStep<
        Clearinghouse<AssetMetadata>,
        Error = AppendError<RegistrationFailure>,
    > + 'a {
        let Self {
            rules,
            record,
            value,
            stamp,
        } = self;
        OracleStep {
            stamp,
            check_asset: RequestCheck { rules, record },
            register_metadata: move |meta: &mut AssetMetadata| {
                meta.register_text(
                    record.clone(),
                    value,
                    &mut contains_key,
                    &mut exact,
                    &mut binary,
                )
                .map_err(RegistrationFailure::Metadata)
            },
        }
    }
}

use super::tables::IndexedMetadata;

impl<'a> AssetRequest<'a> {
    /// Main supplies the override ID only. Resolve custom keys against
    /// the selected clearinghouse, including a pair still being staged.
    pub fn indexed_step<T: 'a>(
        self,
        mut exact: impl FnMut(&str) -> Option<[u8; 16]> + 'a,
        mut binary: impl FnMut(u64) -> Option<[u8; 16]> + 'a,
    ) -> impl RegistrationAssetStep<
        Clearinghouse<IndexedMetadata<T>>,
        Error = AppendError<RegistrationFailure>,
    > + 'a {
        let Self {
            rules,
            record,
            value,
            stamp,
        } = self;
        OracleStep {
            stamp,
            check_asset: RequestCheck { rules, record },
            register_metadata: move |meta: &mut IndexedMetadata<T>| {
                meta.register_text(record.clone(), value, &mut exact, &mut binary)
                    .map_err(RegistrationFailure::Metadata)
            },
        }
    }
}
