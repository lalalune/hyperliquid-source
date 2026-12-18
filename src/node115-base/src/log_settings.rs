//! First-party `base` diagnostic, logging, and metadata types from node #115.
//! The filename slots share the Option formatter at 0x1552510. The
//! configuration builder checks each for absence before copying its bytes.

/// Internal workspace crate enum (`0x1534270..0x153429f`, 47 B, 13 variants).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Crate {
    Base,
    PeriBase,
    Infra,
    Live,
    Nexus,
    Trade,
    Nn,
    L1,
    Node,
    Peripheral,
    NetUtils,
    Db,
    EvmRpc,
}

impl Crate {
    pub const ALL: [Self; 13] = [
        Self::Base,
        Self::PeriBase,
        Self::Infra,
        Self::Live,
        Self::Nexus,
        Self::Trade,
        Self::Nn,
        Self::L1,
        Self::Node,
        Self::Peripheral,
        Self::NetUtils,
        Self::Db,
        Self::EvmRpc,
    ];
}

/// Phrase check error enum (`0x1544470..0x15444a3`, 51 B).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PhraseCheckError {
    ExpectedPhraseNotFound,
    UnexpectedPhraseFound,
}

/// File compression arguments (`0x150cfe0..0x150d0bd`, 221 B, `base/src/fu.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZipInnerArgs {
    pub silent: bool,
    pub remove_orig: bool,
}

/// Logger verbosity level for [`LogSettings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

/// Logger configuration (`0x1544270..0x154446c` 508 B & `0x15528b0..0x1552aa9` 505 B).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogSettings {
    pub level: LogLevel,
    pub err_fln: Option<String>,
    pub stdout_fln: Option<String>,
    pub throttle: bool,
    pub log_to_stdout: bool,
    pub n_overflow_files: u32,
    pub custom_dir: Option<String>,
}

/// Wallet result at 0x1588750. Each scalar is stored least significant limb first.
/// The final byte at +64 is followed by seven bytes of alignment padding.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}

// Both scalar vtables in the Signature formatter lead to U256 Display
// (0x5bb7a30), including when the surrounding formatter uses hexadecimal Debug.
struct DecimalScalar<'a>(&'a [u64; 4]);

impl std::fmt::Debug for DecimalScalar<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut limbs = *self.0;
        if limbs == [0; 4] {
            return f.write_str("0");
        }
        let mut digits = [0; 78];
        let mut start = digits.len();
        while limbs != [0; 4] {
            let mut carry = 0u128;
            for limb in limbs.iter_mut().rev() {
                let value = (carry << 64) | u128::from(*limb);
                *limb = (value / 10) as u64;
                carry = value % 10;
            }
            start -= 1;
            digits[start] = b'0' + carry as u8;
        }
        let text = std::str::from_utf8(&digits[start..]).expect("decimal digits");
        f.pad_integral(true, "", text)
    }
}

impl std::fmt::Debug for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signature")
            .field("r", &DecimalScalar(&self.r))
            .field("s", &DecimalScalar(&self.s))
            .field("v", &&self.v)
            .finish()
    }
}

#[cfg(test)]
mod signature_tests {
    use super::Signature;

    #[test]
    fn wallet_result_layout() {
        assert_eq!(std::mem::offset_of!(Signature, r), 0);
        assert_eq!(std::mem::offset_of!(Signature, s), 32);
        assert_eq!(std::mem::offset_of!(Signature, v), 64);
        assert_eq!(std::mem::size_of::<Signature>(), 72);
        assert_eq!(std::mem::size_of::<Option<Signature>>(), 80);
    }

    #[test]
    fn scalar_decimal_and_recovery_byte_debug() {
        let sig = Signature {
            r: [0; 4],
            s: [u64::MAX; 4],
            v: 27,
        };
        assert_eq!(
            format!("{sig:?}"),
            "Signature { r: 0, s: 115792089237316195423570985008687907853269984665640564039457584007913129639935, v: 27 }"
        );
        let sig = Signature {
            r: [0, 1, 0, 0],
            s: [123, 0, 0, 0],
            v: 30,
        };
        assert_eq!(
            format!("{sig:x?}"),
            "Signature { r: 18446744073709551616, s: 123, v: 1e }"
        );
    }
}
