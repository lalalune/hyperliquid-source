//! Node #115 decoders for the EVM logs that `0x42100c0` turns into Core deposits:
//! `Transfer` (`0x3897340`) and `Received` (`0x3897560`). Compiled evidence:
//! `research/work-items/RE-011-node115-evm-identity-batch-7`.

type Word = [u8; 32];
type Address = [u8; 20];

/// `keccak256("Received(address,uint256)")`
pub const RECEIVED_TOPIC: Word = [
    0x88, 0xa5, 0x96, 0x6d, 0x37, 0x0b, 0x99, 0x19, 0xb2, 0x0f, 0x3e, 0x2c, 0x13, 0xff, 0x65, 0x70,
    0x6f, 0x19, 0x6a, 0x4e, 0x32, 0xcc, 0x2c, 0x12, 0xbf, 0x57, 0x08, 0x8f, 0x88, 0x52, 0x58, 0x74,
];

/// `keccak256("Transfer(address,address,uint256)")`
pub const TRANSFER_TOPIC: Word = [
    0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa,
    0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef,
];

/// Decode failure, in the order the node checks. Values are its error tags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DepositLogError {
    TopicCount = 0x0b,
    Signature = 0x07,
    ShortData = 0x01,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Received {
    pub user: Address,
    /// Big-endian `uint256`.
    pub amount: Word,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transfer {
    pub from: Address,
    pub to: Address,
    /// Big-endian `uint256`.
    pub value: Word,
}

/// Addresses in the indexed topics, then the first data word. The twelve bytes
/// before each address and any data after the first word are ignored.
fn decode<const N: usize>(
    signature: &Word,
    topics: &[Word],
    data: &[u8],
) -> Result<([Address; N], Word), DepositLogError> {
    let (first, rest) = topics.split_first().ok_or(DepositLogError::TopicCount)?;
    let indexed: &[Word; N] = rest.try_into().map_err(|_| DepositLogError::TopicCount)?;
    if first != signature {
        return Err(DepositLogError::Signature);
    }
    let amount = data.first_chunk().ok_or(DepositLogError::ShortData)?;
    let address = |topic: &Word| *topic.last_chunk().expect("a topic has 32 bytes");
    Ok((indexed.each_ref().map(address), *amount))
}

/// `0x3897560`
pub fn decode_received(topics: &[Word], data: &[u8]) -> Result<Received, DepositLogError> {
    let ([user], amount) = decode(&RECEIVED_TOPIC, topics, data)?;
    Ok(Received { user, amount })
}

/// `0x3897340`
pub fn decode_transfer(topics: &[Word], data: &[u8]) -> Result<Transfer, DepositLogError> {
    let ([from, to], value) = decode(&TRANSFER_TOPIC, topics, data)?;
    Ok(Transfer { from, to, value })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{keccak256, HYPE_RECEIVED_EVENT};

    /// A topic whose padding is not zero.
    fn topic(address: u8) -> Word {
        let mut word = [0xee; 32];
        word[12..].fill(address);
        word
    }

    #[test]
    fn topics_are_the_signature_hashes() {
        assert_eq!(keccak256(HYPE_RECEIVED_EVENT.as_bytes()), RECEIVED_TOPIC);
        let transfer = b"Transfer(address,address,uint256)";
        assert_eq!(keccak256(transfer), TRANSFER_TOPIC);
    }

    #[test]
    fn decodes_both_logs() {
        let data: Vec<u8> = (0..40).collect();
        let amount = *data.first_chunk().unwrap();
        assert_eq!(
            decode_received(&[RECEIVED_TOPIC, topic(1)], &data),
            Ok(Received {
                user: [1; 20],
                amount
            })
        );
        assert_eq!(
            decode_transfer(&[TRANSFER_TOPIC, topic(1), topic(2)], &data),
            Ok(Transfer {
                from: [1; 20],
                to: [2; 20],
                value: amount
            })
        );
    }

    #[test]
    fn reports_the_first_failure() {
        use DepositLogError::*;
        let received = |topics: &[Word], data: &[u8]| decode_received(topics, data).unwrap_err();
        assert_eq!(received(&[], &[]), TopicCount);
        assert_eq!(received(&[topic(0)], &[]), TopicCount);
        assert_eq!(received(&[topic(0); 3], &[]), TopicCount);
        assert_eq!(received(&[topic(0); 2], &[]), Signature);
        assert_eq!(received(&[RECEIVED_TOPIC, topic(1)], &[0; 31]), ShortData);
        let transfer = decode_transfer(&[TRANSFER_TOPIC, topic(1)], &[0; 32]);
        assert_eq!(transfer, Err(TopicCount));
    }
}
