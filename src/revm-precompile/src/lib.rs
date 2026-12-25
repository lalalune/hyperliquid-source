#![forbid(unsafe_code)]
//! Independently authored Rust reconstruction of Hyperliquid node #115
//! `z_forks/revm-precompile`.
//!
//! Covers the spec-keyed standard precompile registry (`0x01..=0x11` and
//! Osaka `0x100` P256VERIFY), the `#115` HyperEVM scaled-precompile divisor
//! table (`0x46a0eb0` / `.data.rel.ro` `0x6492f30`), EIP-2537 BLS12-381
//! G1/G2 MSM discount tables, and identity precompile (`0x04`).

use std::collections::BTreeMap;
use std::fmt;

/// 20-byte EVM precompile address.
pub type Address = [u8; 20];

/// Build a standard low-byte precompile address (`0x00..00<hi><lo>`).
pub const fn u16_to_address(value: u16) -> Address {
    let mut addr = [0u8; 20];
    let bytes = value.to_be_bytes();
    addr[18] = bytes[0];
    addr[19] = bytes[1];
    addr
}

/// Hardfork specification selector for `Precompiles::new`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PrecompileSpecId {
    Homestead,
    Byzantium,
    Istanbul,
    Berlin,
    Cancun,
    Prague,
    Osaka,
}

/// Canonical identifier for a standard EVM precompile.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PrecompileId {
    EcRec,
    Sha256,
    Ripemd160,
    Identity,
    ModExp,
    Bn254Add,
    Bn254Mul,
    Bn254Pairing,
    Blake2F,
    KzgPointEvaluation,
    Bls12G1Add,
    Bls12G1Msm,
    Bls12G2Add,
    Bls12G2Msm,
    Bls12Pairing,
    Bls12MapFpToG1,
    Bls12MapFp2ToG2,
    P256Verify,
}

impl PrecompileId {
    /// Standard 20-byte EVM precompile address.
    pub const fn address(self) -> Address {
        match self {
            Self::EcRec => u16_to_address(0x01),
            Self::Sha256 => u16_to_address(0x02),
            Self::Ripemd160 => u16_to_address(0x03),
            Self::Identity => u16_to_address(0x04),
            Self::ModExp => u16_to_address(0x05),
            Self::Bn254Add => u16_to_address(0x06),
            Self::Bn254Mul => u16_to_address(0x07),
            Self::Bn254Pairing => u16_to_address(0x08),
            Self::Blake2F => u16_to_address(0x09),
            Self::KzgPointEvaluation => u16_to_address(0x0a),
            Self::Bls12G1Add => u16_to_address(0x0b),
            Self::Bls12G1Msm => u16_to_address(0x0c),
            Self::Bls12G2Add => u16_to_address(0x0d),
            Self::Bls12G2Msm => u16_to_address(0x0e),
            Self::Bls12Pairing => u16_to_address(0x0f),
            Self::Bls12MapFpToG1 => u16_to_address(0x10),
            Self::Bls12MapFp2ToG2 => u16_to_address(0x11),
            Self::P256Verify => u16_to_address(0x100),
        }
    }

    /// HyperEVM scaled gas divisor from `#115` `.data.rel.ro` `0x6492f30` (`0x46a0eb0`).
    pub const fn hyperevm_gas_divisor(self) -> Option<u64> {
        match self {
            Self::EcRec => Some(5),
            Self::ModExp
            | Self::Bn254Add
            | Self::Bn254Mul
            | Self::Bn254Pairing
            | Self::Blake2F => Some(10),
            Self::KzgPointEvaluation => Some(40),
            _ => None,
        }
    }
}

/// Precompile execution error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrecompileError {
    OutOfGas,
    Blake2WrongLength,
    Blake2WrongFinalIndicatorFlag,
    ModexpExpOverflow,
    ModexpBaseOverflow,
    ModexpModOverflow,
    Bn254FieldPointNotAMember,
    Bn254AffineGFailedToCreate,
    Bn254PairLength,
    BlobInvalidInputLength,
    BlobMismatchedVersion,
    BlobVerifyKzgProofFailed,
    Bls12381G1NotOnCurve,
    Bls12381G1NotInSubgroup,
    Bls12381G2NotOnCurve,
    Bls12381G2NotInSubgroup,
    Bls12381ScalarInputLength,
    Bls12381G1AddInputLength,
    Bls12381G1MsmInputLength,
    Bls12381G2AddInputLength,
    Bls12381G2MsmInputLength,
    Bls12381PairingInputLength,
    Bls12381MapFpToG1InputLength,
    Bls12381MapFp2ToG2InputLength,
    Bls12381FpPaddingInvalid,
    Other(String),
}

impl fmt::Display for PrecompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfGas => f.write_str("out of gas"),
            Self::Other(msg) => f.write_str(msg),
            other => write!(f, "{other:?}"),
        }
    }
}

impl std::error::Error for PrecompileError {}

/// Precompile execution output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrecompileOutput {
    pub gas_used: u64,
    pub bytes: Vec<u8>,
}

impl PrecompileOutput {
    pub const fn new(gas_used: u64, bytes: Vec<u8>) -> Self {
        Self { gas_used, bytes }
    }
}

pub type PrecompileResult = Result<PrecompileOutput, PrecompileError>;

/// Precompile entry descriptor in a `Precompiles` registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrecompileEntry {
    pub id: PrecompileId,
    pub address: Address,
    pub hyperevm_gas_divisor: Option<u64>,
}

/// Spec-keyed precompile registry matching `#115` `revm_precompile::Precompiles`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Precompiles {
    inner: BTreeMap<Address, PrecompileEntry>,
}

impl Precompiles {
    /// Construct the precompile set active at `spec_id`.
    pub fn new(spec_id: PrecompileSpecId) -> Self {
        let mut set = Self::default();
        set.extend_ids(&[
            PrecompileId::EcRec,
            PrecompileId::Sha256,
            PrecompileId::Ripemd160,
            PrecompileId::Identity,
        ]);
        if spec_id >= PrecompileSpecId::Byzantium {
            set.extend_ids(&[
                PrecompileId::ModExp,
                PrecompileId::Bn254Add,
                PrecompileId::Bn254Mul,
                PrecompileId::Bn254Pairing,
            ]);
        }
        if spec_id >= PrecompileSpecId::Istanbul {
            set.extend_ids(&[PrecompileId::Blake2F]);
        }
        if spec_id >= PrecompileSpecId::Cancun {
            set.extend_ids(&[PrecompileId::KzgPointEvaluation]);
        }
        if spec_id >= PrecompileSpecId::Prague {
            set.extend_ids(&[
                PrecompileId::Bls12G1Add,
                PrecompileId::Bls12G1Msm,
                PrecompileId::Bls12G2Add,
                PrecompileId::Bls12G2Msm,
                PrecompileId::Bls12Pairing,
                PrecompileId::Bls12MapFpToG1,
                PrecompileId::Bls12MapFp2ToG2,
            ]);
        }
        if spec_id >= PrecompileSpecId::Osaka {
            set.extend_ids(&[PrecompileId::P256Verify]);
        }
        set
    }

    pub fn extend_ids(&mut self, ids: &[PrecompileId]) {
        for &id in ids {
            let entry = PrecompileEntry {
                id,
                address: id.address(),
                hyperevm_gas_divisor: id.hyperevm_gas_divisor(),
            };
            self.inner.insert(entry.address, entry);
        }
    }

    pub fn contains(&self, address: &Address) -> bool {
        self.inner.contains_key(address)
    }

    pub fn get(&self, address: &Address) -> Option<&PrecompileEntry> {
        self.inner.get(address)
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn addresses(&self) -> impl Iterator<Item = &Address> {
        self.inner.keys()
    }
}

/// HyperEVM scaled standard-precompile gas divisor lookup (`#115` `0x46a0eb0`).
pub const fn hyperevm_scaled_divisor(address: &Address) -> Option<u64> {
    let mut i = 0;
    while i < 19 {
        if address[i] != 0 {
            return None;
        }
        i += 1;
    }
    match address[19] {
        0x01 => Some(5),
        0x05..=0x09 => Some(10),
        0x0a => Some(40),
        _ => None,
    }
}

/// Ordinary identity result after the node's precompile result conversion.
/// These discriminants are the status byte at +0x58, not callback tags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum IdentityStatus {
    Return = 0x02,
    OutOfGas = 0x23,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityFrame {
    pub status: IdentityStatus,
    pub bytes: Vec<u8>,
    pub gas_remaining: u64,
    pub reservoir: u64,
}

impl Precompiles {
    /// Run only the ordinary identity route. None leaves other addresses
    /// to their own handlers. The reservoir is separate from spendable gas.
    pub fn run_identity_frame(
        &self,
        address: &Address,
        input: &[u8],
        gas_limit: u64,
        reservoir: u64,
    ) -> Option<IdentityFrame> {
        if self.get(address)?.id != PrecompileId::Identity {
            return None;
        }
        Some(match identity_output(input, gas_limit) {
            Some(output) => IdentityFrame {
                status: IdentityStatus::Return,
                bytes: output.bytes,
                gas_remaining: gas_limit - output.gas_used,
                reservoir,
            },
            None => IdentityFrame {
                status: IdentityStatus::OutOfGas,
                bytes: Vec::new(),
                gas_remaining: 0,
                reservoir,
            },
        })
    }
}

/// Identity precompile (`0x04`): linear gas `15 + 3 * ceil(len / 32)`.
pub fn identity_run(input: &[u8], gas_limit: u64) -> PrecompileResult {
    identity_output(input, gas_limit).ok_or(PrecompileError::OutOfGas)
}

fn identity_output(input: &[u8], gas_limit: u64) -> Option<PrecompileOutput> {
    let words = (input.len() as u64).div_ceil(32);
    let gas_used = 15u64.checked_add(words.checked_mul(3)?)?;
    (gas_used <= gas_limit).then(|| PrecompileOutput::new(gas_used, input.to_vec()))
}

/// EIP-2537 BLS12-381 MSM gas multiplier (`1000`).
pub const BLS12_MSM_MULTIPLIER: u64 = 1000;
/// EIP-2537 BLS12-381 G1 MSM base gas cost (`12000`).
pub const BLS12_G1_MSM_BASE_GAS: u64 = 12_000;
/// EIP-2537 BLS12-381 G2 MSM base gas cost (`22500`).
pub const BLS12_G2_MSM_BASE_GAS: u64 = 22_500;

/// EIP-2537 BLS12-381 G1 MSM discount table (length 128).
pub const DISCOUNT_TABLE_G1: [u16; 128] = [
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677,
    673, 669, 665, 661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627,
    625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604, 603, 601, 599, 598,
    596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576,
    575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563, 562, 561, 560, 559,
    558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545, 544,
    543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531,
    530, 529, 528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519,
];

/// EIP-2537 BLS12-381 G2 MSM discount table (length 128).
pub const DISCOUNT_TABLE_G2: [u16; 128] = [
    1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717,
    711, 704, 699, 693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652, 649, 646,
    643, 640, 637, 634, 632, 629, 627, 624, 622, 620, 618, 615, 613, 611, 609, 607,
    606, 604, 602, 600, 598, 597, 595, 593, 592, 590, 589, 587, 586, 584, 583, 582,
    580, 579, 578, 576, 575, 574, 573, 571, 570, 569, 568, 567, 566, 565, 563, 562,
    561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 552, 551, 550, 549, 548, 547,
    546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536, 535, 535,
    534, 533, 532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524,
];

/// EIP-2537 required gas for a k-point MSM.
pub fn msm_required_gas(k: usize, discount_table: &[u16; 128], multiplication_cost: u64) -> u64 {
    if k == 0 {
        return 0;
    }
    let idx = (k - 1).min(discount_table.len() - 1);
    let discount = u64::from(discount_table[idx]);
    (k as u64)
        .saturating_mul(discount)
        .saturating_mul(multiplication_cost)
        / BLS12_MSM_MULTIPLIER
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_precompile_counts_match_fork_progression() {
        assert_eq!(Precompiles::new(PrecompileSpecId::Homestead).len(), 4);
        assert_eq!(Precompiles::new(PrecompileSpecId::Byzantium).len(), 8);
        assert_eq!(Precompiles::new(PrecompileSpecId::Istanbul).len(), 9);
        assert_eq!(Precompiles::new(PrecompileSpecId::Cancun).len(), 10);
        assert_eq!(Precompiles::new(PrecompileSpecId::Prague).len(), 17);
        let osaka = Precompiles::new(PrecompileSpecId::Osaka);
        assert_eq!(osaka.len(), 18);
        assert!(osaka.contains(&u16_to_address(0x100)));
    }

    #[test]
    fn hyperevm_scaled_divisors_match_node115_table() {
        let want = [(1u8, 5u64), (5, 10), (6, 10), (7, 10), (8, 10), (9, 10), (10, 40)];
        for b in 0..=255u8 {
            let addr = u16_to_address(u16::from(b));
            let expected = want.iter().find(|(a, _)| *a == b).map(|(_, d)| *d);
            assert_eq!(hyperevm_scaled_divisor(&addr), expected);
        }
        let mut non_zero_prefix = u16_to_address(0x01);
        non_zero_prefix[0] = 1;
        assert_eq!(hyperevm_scaled_divisor(&non_zero_prefix), None);
    }

    #[test]
    fn identity_frame_keeps_reservoir_on_both_sides_of_the_word_boundary() {
        let registry = Precompiles::new(PrecompileSpecId::Homestead);
        let address = PrecompileId::Identity.address();
        let run = |addr, len| registry.run_identity_frame(&addr, &vec![7; len], 19, u64::MAX);
        assert_eq!(run(address, 32), Some(IdentityFrame {
            status: IdentityStatus::Return,
            bytes: vec![7; 32],
            gas_remaining: 1,
            reservoir: u64::MAX,
        }));
        assert_eq!(run(address, 33), Some(IdentityFrame {
            status: IdentityStatus::OutOfGas,
            bytes: Vec::new(),
            gas_remaining: 0,
            reservoir: u64::MAX,
        }));
        assert_eq!(run(PrecompileId::Sha256.address(), 32), None);
        assert_eq!(run(u16_to_address(0x104), 32), None);
        assert_eq!(Precompiles::default().run_identity_frame(&address, &[], 15, 0), None);
    }

    #[test]
    fn identity_and_msm_gas_semantics() {
        let out = identity_run(b"hyperliquid", 100).unwrap();
        assert_eq!(out.gas_used, 18);
        assert_eq!(out.bytes, b"hyperliquid");
        assert_eq!(identity_run(b"hyperliquid", 17), Err(PrecompileError::OutOfGas));

        assert_eq!(msm_required_gas(0, &DISCOUNT_TABLE_G1, BLS12_G1_MSM_BASE_GAS), 0);
        assert_eq!(msm_required_gas(1, &DISCOUNT_TABLE_G1, BLS12_G1_MSM_BASE_GAS), 12_000);
        assert_eq!(msm_required_gas(2, &DISCOUNT_TABLE_G1, BLS12_G1_MSM_BASE_GAS), 22_776);
        assert_eq!(msm_required_gas(200, &DISCOUNT_TABLE_G2, BLS12_G2_MSM_BASE_GAS), 2_358_000);
    }
}
