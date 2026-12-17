//! Node #115 `global_constants/src/aws_name.rs` reconstruction.
//!
//! All 79 variant names and discriminants (`0..=78`) are bound directly to
//! node #115 `.data.rel.ro` pointer/length arrays at `0x63f8788` and
//! `0x6410ce8`, plain classifier `0x1775500`, serde classifier `0x1774100`,
//! and formatter `0x1774e60` (jump table `0x481bd0`).

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::str::FromStr;

/// Error returned when parsing an unknown `AwsName` spelling.
///
/// Stands in for `strum::ParseError`: its debug formatter is node #115
/// `0x1774e40`, placed by the `_ZN54_` symbol order (literal `0x481fb5`).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VariantNotFound;

impl fmt::Debug for VariantNotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VariantNotFound")
    }
}

impl fmt::Display for VariantNotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Matching variant not found")
    }
}

impl std::error::Error for VariantNotFound {}

/// Error returned by the non-panicking [`AwsName::try_read_from_file`] helper.
#[derive(Debug)]
pub enum AwsNameFileError {
    Io(io::Error),
    Parse(VariantNotFound),
}

impl fmt::Display for AwsNameFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "failed to read aws_name file: {err}"),
            Self::Parse(err) => write!(f, "failed to parse aws_name file: {err}"),
        }
    }
}

impl std::error::Error for AwsNameFileError {}

// The same discriminants drive the wire spellings, the 79 display arms
// at 0x1774e60 and the length-dispatched classifier at 0x1775500.
macro_rules! aws_names {
    ($($name:ident = $tag:literal,)+) => {
        /// Complete node #115 name set in discriminant order.
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        #[repr(u8)]
        pub enum AwsName {
            $($name = $tag,)+
        }

        impl AwsName {
            pub const ALL: [Self; Self::COUNT] = [$(Self::$name,)+];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$name => stringify!($name),)+
                }
            }
        }

        impl fmt::Display for AwsName {
            #[inline(never)]
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(Self::$name => f.pad(stringify!($name)),)+
                }
            }
        }

        impl FromStr for AwsName {
            type Err = VariantNotFound;

            #[inline(never)]
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let name = match s {
                    $(stringify!($name) => Self::$name,)+
                    _ => return Err(VariantNotFound),
                };
                Ok(name)
            }
        }
    };
}

aws_names! {
    Ec = 0,
    DummyTokyo = 1,
    DummyTokyo2 = 2,
    GaOnchain = 3,
    GbOnchain = 4,
    NodeTestnet = 5,
    NodeTestnet2 = 6,
    NodeTestnet3 = 7,
    NodeTestnet4 = 8,
    Ea = 9,
    Ea2 = 10,
    Ea3 = 11,
    EaMm = 12,
    EaTx = 13,
    HeavyTestnet = 14,
    HeavyMainnet = 15,
    Eb = 16,
    Ed = 17,
    Ee = 18,
    SoloTestnet = 19,
    SoloMainnet = 20,
    LockerTestnet = 21,
    LockerMainnet = 22,
    RpcTestnet = 23,
    RpcSandbox = 24,
    RpcMainnet = 25,
    RpcMainnet2 = 26,
    Sa = 27,
    Sb = 28,
    Sc = 29,
    Sd = 30,
    WebSandbox = 31,
    SoloSandbox = 32,
    NvTestnet = 33,
    NvTestnet2 = 34,
    NvMainnet = 35,
    NvMainnet2 = 36,
    NvMainnet3 = 37,
    JoinMainnet = 38,
    DummyNv = 39,
    FBinSpot = 40,
    FBinSpot2 = 41,
    FBinSpot3 = 42,
    FBinSpot4 = 43,
    FBinSpot5 = 44,
    FBinSpot6 = 45,
    FBinSpot7 = 46,
    FBinSpot8 = 47,
    FBinPerp = 48,
    FBinPerp2 = 49,
    FOkexSpot = 50,
    FOkexSpot2 = 51,
    FOkexPerp = 52,
    FHuobiSpot = 53,
    FHuobiSpot2 = 54,
    FHuobiSpot3 = 55,
    FHuobiSpot4 = 56,
    FHuobiPi = 57,
    FHuobiPerp = 58,
    FCobSpot = 59,
    FKraSpot = 60,
    FBybitSpot = 61,
    ScratchDummy = 62,
    ScratchCron = 63,
    OBinSpot = 64,
    FHlPerp = 65,
    GaHlPerp = 66,
    GaHlPerp2 = 67,
    GaHlPerp3 = 68,
    GbHlPerp = 69,
    GbHlPerp2 = 70,
    GbHlPerp3 = 71,
    GcHlPerp = 72,
    GcHlPerp2 = 73,
    GdHlPerp = 74,
    GdHlPerp2 = 75,
    GsHlPerp = 76,
    EaHlPerp = 77,
    EbHlPerp = 78,
}

impl AwsName {
    /// Total number of valid discriminants (`0..79`), matching `.rodata` bound
    /// diagnostic `variant index 0 <= i < 79` at `0x464893`.
    pub const COUNT: usize = 79;

    /// Sentinel byte written for unknown/missing values in the target's plain
    /// classifier (`0x1775500`) and struct visitor (`0x17771b0`).
    pub const UNKNOWN_SENTINEL: u8 = 79;

    /// Fallback returned by `read_aws_name` (`0x17783e0`, `mov $0x21, %bpl` at
    /// `0x177845c`) when reading or parsing `{code_dir}/static_config` fails.
    pub const DEFAULT_FALLBACK: Self = Self::NvTestnet;

    /// Bitmask observed at `STATIC_CONFIG.aws_name` call sites (`0x2a35c66`..,
    /// `0x4fbd23d`..): `cmp rax, 0x20; bt 0x10078c000, rax`.
    /// Selects `{HeavyTestnet(14), HeavyMainnet(15), SoloTestnet(19),
    /// SoloMainnet(20), LockerTestnet(21), LockerMainnet(22), SoloSandbox(32)}`.
    pub const SOLO_HEAVY_LOCKER_MASK: u64 = 0x1_0078_c000;

    #[inline]
    pub const fn discriminant(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_discriminant(byte: u8) -> Option<Self> {
        if (byte as usize) < Self::COUNT {
            Some(Self::ALL[byte as usize])
        } else {
            None
        }
    }

    /// Plain classifier matching `0x1775500` (returns `79` on unknown spelling).
    pub fn classify_byte(s: &str) -> u8 {
        match Self::from_str(s) {
            Ok(variant) => variant.discriminant(),
            Err(_) => Self::UNKNOWN_SENTINEL,
        }
    }

    /// Classify a raw name as in the MessagePack byte visitor at 0x14bf120.
    /// Invalid UTF-8 cannot match an ASCII spelling. Lossy conversion is
    /// confined to the visitor's error diagnostic.
    pub fn classify_bytes(bytes: &[u8]) -> u8 {
        match std::str::from_utf8(bytes) {
            Ok(name) => Self::classify_byte(name),
            Err(_) => Self::UNKNOWN_SENTINEL,
        }
    }

    /// Trim Unicode `White_Space` (matching `0x1778840`) and parse as `AwsName`.
    pub fn from_trimmed_str(s: &str) -> Result<Self, VariantNotFound> {
        Self::from_str(s.trim())
    }

    /// Non-panicking reader for `{cham_dir}/aws_name`.
    pub fn try_read_from_file(path: &Path) -> Result<Self, AwsNameFileError> {
        let raw = fs::read_to_string(path).map_err(AwsNameFileError::Io)?;
        Self::from_trimmed_str(&raw).map_err(AwsNameFileError::Parse)
    }

    /// Panicking missing-name fallback reader matching `0x1773fd0`
    /// (`aws_name.rs:295:44` read unwrap and `aws_name.rs:295:68` parse unwrap).
    pub fn read_from_file(path: &Path) -> Self {
        let raw = fs::read_to_string(path).unwrap();
        Self::from_trimmed_str(&raw).unwrap()
    }

    /// 79-entry `f64` lookup table observed at `.rodata` VA `0x4671d0`
    /// (loaded by `0x15474e7` via `STATIC_CONFIG.aws_name`):
    /// `1.0` for the 18 mainnet/Tokyo/Ea variants, `5.0` for all 61 others.
    pub const fn rodata_4671d0_f64(self) -> f64 {
        match self {
            Self::DummyTokyo
            | Self::DummyTokyo2
            | Self::Ea
            | Self::Ea2
            | Self::Ea3
            | Self::EaMm
            | Self::EaTx
            | Self::HeavyMainnet
            | Self::Eb
            | Self::Ee
            | Self::SoloMainnet
            | Self::LockerMainnet
            | Self::RpcMainnet
            | Self::RpcMainnet2
            | Self::NvMainnet
            | Self::NvMainnet2
            | Self::NvMainnet3
            | Self::JoinMainnet => 1.0,
            _ => 5.0,
        }
    }

    /// Index the full 79-entry factor table used by the scheduled observer.
    #[inline]
    pub const fn scheduled_factor(self) -> f64 {
        const FACTORS: [f64; AwsName::COUNT] = {
            let mut table = [0.0; AwsName::COUNT];
            let mut i = 0;
            while i < AwsName::COUNT {
                table[i] = AwsName::ALL[i].rodata_4671d0_f64();
                i += 1;
            }
            table
        };
        FACTORS[self as usize]
    }

    /// The two return registers at 0x1568d9e encode a constant and a non-scratch flag.
    #[inline]
    pub const fn scratch_name_pair(self) -> (u8, bool) {
        (2, !matches!(self, Self::ScratchDummy | Self::ScratchCron))
    }

    /// Observed bitmask predicate (`cmp rax, 0x20; bt 0x10078c000, rax`).
    #[inline]
    pub const fn is_solo_heavy_or_locker(self) -> bool {
        self.matches_bitmask(0x20, Self::SOLO_HEAVY_LOCKER_MASK)
    }

    /// Scratch-host predicate verified at node #115 FDE `0x1568d80..0x1568dd6`
    /// (`RE-015-i3909-static-config-factor-and-predicates`, 100% raw-equal):
    /// selects `ScratchDummy` (62) and `ScratchCron` (63).
    #[inline]
    pub const fn is_scratch(self) -> bool {
        matches!(self, Self::ScratchDummy | Self::ScratchCron)
    }

    /// Helper matching LLVM's `cmp reg, max; ja false; bt mask, reg` pattern
    /// used across `STATIC_CONFIG.aws_name` call sites.
    #[inline]
    pub const fn matches_bitmask(self, max_inclusive: u8, mask: u64) -> bool {
        let idx = self as u8;
        idx <= max_inclusive && idx < 64 && ((mask >> idx) & 1) != 0
    }

    /// Guard observed inlined at `0x2e12c68` and `0x2e12fde` (`global_constants/src/aws_name.rs:213:29`,
    /// inside validator-pair disconnect alerting `0x2e11b00..0x2e13c3a`): panics with
    /// `unimplemented!()` (`"not implemented"` at `.rodata` `0x481f69`) when called for
    /// `ChainName::Local` (discriminant `0`), and succeeds for `Sandbox`, `Testnet`, and `Mainnet`.
    pub fn assert_non_local_chain(chain: node115_chain_name_codec::ChainName) {
        if chain == node115_chain_name_codec::ChainName::Local {
            unimplemented!();
        }
    }
}

/// Resolve the process path for a missing configuration field (node #115 0x1772fa0).
#[inline(never)]
pub fn aws_name_path() -> String {
    let home = crate::static_config::home_dir();
    let dir = crate::static_config::resolve_cham_dir(&home);
    format!("{dir}/aws_name")
}

/// Read and parse the required default name (node #115 0x1773fd0).
#[inline(never)]
pub fn read_aws_name_fallback() -> AwsName {
    fs::read_to_string(aws_name_path())
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}
