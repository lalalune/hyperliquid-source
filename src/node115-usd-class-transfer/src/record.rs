use super::{HyperliquidChain, UsdClassTransferAction};

impl<'a> UsdClassTransferAction<'a> {
    /// Reads the used prefix of a #115 in-memory Action (not MessagePack).
    /// The caller supplies the amount bytes separately. Never follow a captured
    /// pointer. The length must agree, but the caller owns the association.
    /// Returns None for another arm, short input or invalid scalar encodings.
    pub fn from_action_record(record: &[u8], amount: &'a [u8]) -> Option<Self> {
        // 0x2bcbbf0 dispatches 0xb9 to 0x2bce326, which skips the selector.
        let selector = u64::from_le_bytes(record.get(..8)?.try_into().ok()?);
        if selector != 0xb9 {
            return None;
        }
        // 0x240ad50 reads through payload + 0x41 inclusive.
        let payload = record.get(8..8 + 0x42)?;
        let length = u64::from_le_bytes(payload[0x10..0x18].try_into().ok()?);
        if length != amount.len() as u64 {
            return None;
        }
        let to_perp = match payload[0x40] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let chain = match payload[0x41] {
            0 => HyperliquidChain::Local,
            1 => HyperliquidChain::Sandbox,
            2 => HyperliquidChain::Testnet,
            3 => HyperliquidChain::Mainnet,
            _ => return None,
        };
        Some(Self {
            tag_key: "type",
            variant: "usdClassTransfer",
            signature_chain_id: payload[0x18..0x38].try_into().ok()?,
            chain,
            amount,
            to_perp,
            nonce: u64::from_le_bytes(payload[0x38..0x40].try_into().ok()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::UsdClassTransferAction as Action;
    use crate::{encode_body, ContainerMode};

    fn record() -> [u8; 74] {
        let mut bytes = [0; 74];
        bytes[0] = 0xb9;
        bytes[16..24].fill(0xff); // deliberately unusable pointer
        bytes[24] = 1;
        bytes[32] = 0xab;
        bytes[63] = 1;
        bytes[64..72].copy_from_slice(&256u64.to_le_bytes());
        bytes[72] = 1;
        bytes[73] = 3;
        bytes
    }

    #[test]
    fn canonical_wire_names_and_field_boundaries() {
        let action = Action::from_action_record(&record(), b"7").unwrap();
        let id = format!("0x1{}ab", "0".repeat(60));
        for mode in [ContainerMode::Map, ContainerMode::Array] {
            let mut expected = vec![0x42];
            let map = mode == ContainerMode::Map;
            expected.push(if map { 0x86 } else { 0x96 });
            for (key, value) in [
                ("type", "usdClassTransfer"),
                ("signatureChainId", id.as_str()),
                ("hyperliquidChain", "Mainnet"),
                ("amount", "7"),
            ] {
                if map {
                    expected.push(0xa0 + key.len() as u8);
                    expected.extend(key.bytes());
                }
                if value == id {
                    expected.extend([0xd9, 65]);
                } else {
                    expected.push(0xa0 + value.len() as u8);
                }
                expected.extend(value.bytes());
            }
            if map {
                expected.extend(b"\xa6toPerp\xc3\xa5nonce");
            } else {
                expected.push(0xc3);
            }
            expected.extend([0xcd, 1, 0]);
            assert_eq!(encode_body(&[0x42], mode, action), expected);
        }
    }

    #[test]
    fn rejects_truncation_wrong_arm_and_invalid_fields() {
        let bytes = record();
        for len in 0..bytes.len() {
            assert!(Action::from_action_record(&bytes[..len], b"7").is_none());
        }
        for (offset, bad) in [(0, 0xb8), (0, 0xba), (7, 1), (31, 1), (72, 2), (73, 4)] {
            let mut changed = bytes;
            changed[offset] = bad;
            assert!(Action::from_action_record(&changed, b"7").is_none());
        }
        assert!(Action::from_action_record(&bytes, b"").is_none());
    }
}
