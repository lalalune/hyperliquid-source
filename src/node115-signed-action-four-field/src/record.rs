//! Borrow the initialized part of an in-memory action, never a wire buffer.
use super::{FourFieldAction, HyperliquidChain};

impl HyperliquidChain {
    pub(crate) fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Local),
            1 => Some(Self::Sandbox),
            2 => Some(Self::Testnet),
            3 => Some(Self::Mainnet),
            _ => None,
        }
    }
}

impl FourFieldAction<'static> {
    /// Project the two wei actions passed to 0x2406120 by 0x2bcbbf0.
    /// Input starts at the action word (delayed record +0x10). Only the
    /// first 57 bytes are read. Unknown tags, chains and short slices fail
    /// closed here, without asserting native behavior on invalid memory.
    pub fn from_record(record: &[u8]) -> Option<Self> {
        let bytes = record.get(..57)?;
        let variant = match u64::from_le_bytes(bytes[..8].try_into().ok()?) {
            0xc3 => "cWithdraw",
            0xc4 => "cDeposit",
            _ => return None,
        };
        Some(Self {
            tag_key: "type",
            variant,
            signature_chain_id: bytes[8..40].try_into().ok()?,
            chain: HyperliquidChain::from_byte(bytes[56])?,
            wei: u64::from_le_bytes(bytes[40..48].try_into().ok()?),
            nonce: u64::from_le_bytes(bytes[48..56].try_into().ok()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{encode_body, ContainerMode};

    #[test]
    fn only_two_full_width_words_reach_the_wei_body() {
        let mut bytes = [0; 64];
        for word in (0..=0xe2u64).chain([0x1c3, 0x1000000c4, u64::MAX]) {
            bytes[..8].copy_from_slice(&word.to_le_bytes());
            let variant = FourFieldAction::from_record(&bytes).map(|a| a.variant);
            assert_eq!(
                variant,
                match word {
                    0xc3 => Some("cWithdraw"),
                    0xc4 => Some("cDeposit"),
                    _ => None,
                }
            );
        }
    }

    #[test]
    fn initialized_span_and_chain_domain() {
        let mut bytes = [0; 57];
        bytes[0] = 0xc4;
        for end in 0..57 {
            assert!(FourFieldAction::from_record(&bytes[..end]).is_none());
        }
        for chain in 0..=255 {
            bytes[56] = chain;
            assert_eq!(FourFieldAction::from_record(&bytes).is_some(), chain < 4);
        }
    }

    #[test]
    fn canonical_envelopes() {
        let mut bytes = [0; 57];
        bytes[0] = 0xc3;
        bytes[8] = 0xab;
        bytes[41] = 1;
        bytes[48] = 128;
        bytes[56] = 2;
        assert_eq!(
            encode_body(
                &[],
                ContainerMode::Array,
                FourFieldAction::from_record(&bytes).unwrap()
            ),
            b"\x95\xa9cWithdraw\xa40xab\xa7Testnet\xcd\x01\x00\xcc\x80"
        );
        bytes[0] = 0xc4;
        assert_eq!(encode_body(&[7], ContainerMode::Map, FourFieldAction::from_record(&bytes).unwrap()),
            b"\x07\x85\xa4type\xa8cDeposit\xb0signatureChainId\xa40xab\xb0hyperliquidChain\xa7Testnet\xa3wei\xcd\x01\x00\xa5nonce\xcc\x80");
    }
}
