//! Reconstructed `z_forks/reth-rpc-eth-types/src/utils.rs` (`#115` `0x171f7e0`,
//! `src/utils.rs:19:13`).

use std::fmt;

/// Error returned when validating an encoded EIP-2718 / legacy raw transaction buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EthUtilsError {
    EmptyRawTransactionData,
    UnsupportedTypedPrefix(u8),
}

impl fmt::Display for EthUtilsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRawTransactionData => f.write_str("empty raw transaction data"),
            Self::UnsupportedTypedPrefix(b) => write!(f, "unsupported transaction type prefix {b:#x}"),
        }
    }
}

impl std::error::Error for EthUtilsError {}

/// Classify a raw EIP-2718 or legacy RLP transaction envelope without external crates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawTxEnvelopeKind {
    LegacyRlp,
    Typed(u8),
}

/// Validate the envelope prefix of raw transaction bytes (`src/utils.rs:19:13`).
pub fn validate_raw_tx_envelope(raw: &[u8]) -> Result<RawTxEnvelopeKind, EthUtilsError> {
    let Some(&first) = raw.first() else {
        return Err(EthUtilsError::EmptyRawTransactionData);
    };
    if first >= 0xc0 {
        Ok(RawTxEnvelopeKind::LegacyRlp)
    } else if matches!(first, 0x01..=0x04) {
        Ok(RawTxEnvelopeKind::Typed(first))
    } else {
        Err(EthUtilsError::UnsupportedTypedPrefix(first))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_legacy_and_typed_envelopes() {
        assert_eq!(validate_raw_tx_envelope(&[]), Err(EthUtilsError::EmptyRawTransactionData));
        assert_eq!(validate_raw_tx_envelope(&[0xf8, 0x6c]), Ok(RawTxEnvelopeKind::LegacyRlp));
        assert_eq!(validate_raw_tx_envelope(&[0x02, 0xf8]), Ok(RawTxEnvelopeKind::Typed(0x02)));
        assert_eq!(
            validate_raw_tx_envelope(&[0x7f]),
            Err(EthUtilsError::UnsupportedTypedPrefix(0x7f))
        );
    }
}
