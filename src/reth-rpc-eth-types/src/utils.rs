//! Receipt preparation at #115 0x171f7e0. Raw envelope classification is separate.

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

/// Validate the envelope prefix of raw transaction bytes.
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

/// Fields read from each receipt by the assembler, independent of Vec layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiptRow {
    pub cumulative_gas_used: u64,
    pub log_count: u64,
}

/// Derived fields passed to the receipt builder at #115 0x16c1830.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiptFields {
    pub signer: [u8; 20],
    pub gas_used: u64,
    pub first_log_index: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidTransactionSignature;

impl InvalidTransactionSignature {
    pub const RPC_CODE: i32 = -32602;
}

impl fmt::Display for InvalidTransactionSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid transaction signature")
    }
}

impl std::error::Error for InvalidTransactionSignature {}

/// Prepare a selected receipt. Both callers supply the block rows separately.
/// Recovery errors lose their original detail before conversion to an RPC error.
///
/// # Panics
/// Panics if the preceding log counts overflow u64 after successful recovery.
pub fn prepare_receipt<E>(
    selected: ReceiptRow,
    rows: &[ReceiptRow],
    ordinal: usize,
    recovered: Result<[u8; 20], E>,
) -> Result<ReceiptFields, InvalidTransactionSignature> {
    let signer = recovered.map_err(|_| InvalidTransactionSignature)?;
    let mut first_log_index = 0u64;
    let mut prior = 0;
    for row in rows.iter().take(ordinal) {
        first_log_index = first_log_index
            .checked_add(row.log_count)
            .expect("attempt to add with overflow");
        prior = row.cumulative_gas_used;
    }
    Ok(ReceiptFields {
        signer,
        gas_used: selected.cumulative_gas_used.saturating_sub(prior),
        first_log_index,
    })
}

/// Transaction-receipt lookup after locating the transaction. An absent row
/// skips recovery. A present row can still return an RPC error.
pub fn receipt_at<E>(
    rows: &[ReceiptRow],
    ordinal: usize,
    recover: impl FnOnce() -> Result<[u8; 20], E>,
) -> Result<Option<ReceiptFields>, InvalidTransactionSignature> {
    let Some(&selected) = rows.get(ordinal) else {
        return Ok(None);
    };
    prepare_receipt(selected, rows, ordinal, recover()).map(Some)
}

#[cfg(test)]
mod receipt_tests {
    use super::*;

    fn row(cumulative_gas_used: u64, log_count: u64) -> ReceiptRow {
        ReceiptRow {
            cumulative_gas_used,
            log_count,
        }
    }

    const SIGNER: [u8; 20] = *b"0123456789abcdefghij";

    #[test]
    fn absence_skips_recovery() {
        assert_eq!(receipt_at::<()>(&[row(1, 2)], 1, || panic!()), Ok(None));
    }

    #[test]
    fn recovery_error_precedes_prefix_overflow() {
        let rows = [row(2, u64::MAX), row(5, 1), row(6, 0)];
        let error = receipt_at(&rows, 2, || Err("detail")).unwrap_err();
        assert_eq!(error, InvalidTransactionSignature);
        assert_eq!(InvalidTransactionSignature::RPC_CODE, -32602);
        assert_eq!(error.to_string(), "invalid transaction signature");
    }

    #[test]
    #[should_panic(expected = "attempt to add with overflow")]
    fn successful_recovery_checks_prefix() {
        let rows = [row(2, u64::MAX), row(5, 1), row(6, 0)];
        let _ = receipt_at(&rows, 2, || Ok::<_, ()>(SIGNER));
    }

    #[test]
    fn excludes_selected_logs_and_clamps_borrow() {
        let rows = [row(7, 3), row(15, 4), row(14, u64::MAX)];
        for (ordinal, gas_used, first_log_index) in [(0, 7, 0), (1, 8, 3), (2, 0, 7)] {
            let fields = receipt_at(&rows, ordinal, || Ok::<_, ()>(SIGNER)).unwrap();
            assert_eq!(
                fields,
                Some(ReceiptFields {
                    signer: SIGNER,
                    gas_used,
                    first_log_index
                })
            );
        }
        let fields = prepare_receipt(row(21, 1), &rows[..2], usize::MAX, Ok::<_, ()>(SIGNER));
        assert_eq!(
            fields.unwrap(),
            ReceiptFields {
                signer: SIGNER,
                gas_used: 6,
                first_log_index: 7
            }
        );
    }
}
