#![no_std]
#![forbid(unsafe_code)]
//! Project four validated compact Locus scalars into their #115 ABCI rows.
//!
//! This is only the `chn`, `pdl`, `hcm`, and `pmu` fragment of Locus slot 0.
//! It does not supply the other twelve Locus fields, a complete slot 0, an
//! Exchange root, checkpoint authentication, or certificate verification.

extern crate alloc;

use alloc::vec;
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
pub use node115_chain_name_codec::ChainName;

/// Size of the materialized compact Exchange/Locus image selected by #115.
pub const COMPACT_STATE_BYTES: usize = 0x42c8;
pub const PMU_OFFSET: usize = 0xb90;
pub const PDL_OFFSET: usize = 0xb98;
pub const HCM_OFFSET: usize = 0xb99;
pub const CHN_OFFSET: usize = 0xb9a;

/// The three named values emitted by the #115 `hcm` writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum HcmMode {
    Disabled = 0,
    ReduceOnly = 1,
    Enabled = 2,
}

impl HcmMode {
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Disabled),
            1 => Some(Self::ReduceOnly),
            2 => Some(Self::Enabled),
            _ => None,
        }
    }

    pub const fn tag(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ReduceOnly => "reduceOnly",
            Self::Enabled => "enabled",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocusScalars {
    pub chn: ChainName,
    pub pdl: bool,
    pub hcm: HcmMode,
    pub pmu: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongSize { expected: usize, actual: usize },
    InvalidPdl(u8),
    InvalidHcm(u8),
    InvalidChn(u8),
}

impl LocusScalars {
    /// Read the four scalar positions from one complete compact image.
    ///
    /// Native raw visitors receive valid Rust values. The tag checks here are
    /// reconstruction-admission checks for untrusted fixtures, not a claim
    /// that the native visitors themselves validate arbitrary process memory.
    pub fn from_compact(image: &[u8]) -> Result<Self, Error> {
        if image.len() != COMPACT_STATE_BYTES {
            return Err(Error::WrongSize {
                expected: COMPACT_STATE_BYTES,
                actual: image.len(),
            });
        }
        let pmu = u64::from_le_bytes(image[PMU_OFFSET..PMU_OFFSET + 8].try_into().unwrap());
        let pdl = match image[PDL_OFFSET] {
            0 => false,
            1 => true,
            found => return Err(Error::InvalidPdl(found)),
        };
        let hcm =
            HcmMode::from_tag(image[HCM_OFFSET]).ok_or(Error::InvalidHcm(image[HCM_OFFSET]))?;
        let chn =
            ChainName::from_tag(image[CHN_OFFSET]).ok_or(Error::InvalidChn(image[CHN_OFFSET]))?;
        Ok(Self { chn, pdl, hcm, pmu })
    }

    /// Return Locus children 5, 6, 13, and 14 in native index order.
    ///
    /// `chn` and `pdl` are one-byte leaves. `hcm` is a one-child branch whose
    /// child 0 hashes its tag widened to LE64. `pmu` hashes its original LE64.
    pub fn root_rows(&self) -> [ReductionRow; 4] {
        [
            leaf(5, &[self.chn.tag()]),
            leaf(6, &[u8::from(self.pdl)]),
            ReductionRow {
                index: 13,
                value: ReductionNode::Nested(vec![leaf(
                    0,
                    &u64::from(self.hcm.tag()).to_le_bytes(),
                )]),
            },
            leaf(14, &self.pmu.to_le_bytes()),
        ]
    }
}

fn leaf(index: u64, preimage: &[u8]) -> ReductionRow {
    ReductionRow {
        index,
        value: ReductionNode::Leaf(blake3_hash(preimage)),
    }
}
