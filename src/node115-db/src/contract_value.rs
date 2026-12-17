//! Binary MessagePack values from the EVM contract point-read path on node #115.
use crate::db_hub::DbKind;
use crate::rocks_db::{PersistentShardKvStore, RocksDbShard};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContractKind<'a> {
    Empty,
    Legacy,
    Delegation(&'a [u8; 20]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractValue<'a> {
    pub original: &'a [u8],
    pub kind: ContractKind<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContractReadError {
    WrongShard,
    Truncated,
    OutsideBinaryMarkerScope(u8),
    InvalidDesignatorLength,
    InvalidDesignatorVersion,
}

/// Decode the first bin8/16/32 value. The observed point-read wrapper returns
/// on decoder success without requiring the entire value buffer to be consumed.
pub fn decode_contract_bin(input: &[u8]) -> Result<ContractValue<'_>, ContractReadError> {
    use ContractReadError::*;
    let (&marker, rest) = input.split_first().ok_or(Truncated)?;
    let (len, header) = match marker {
        0xc4 => (usize::from(*rest.first().ok_or(Truncated)?), 1),
        0xc5 => {
            let size = rest.get(..2).ok_or(Truncated)?;
            (usize::from(u16::from_be_bytes([size[0], size[1]])), 2)
        }
        0xc6 => {
            let size = rest.get(..4).ok_or(Truncated)?;
            (
                u32::from_be_bytes([size[0], size[1], size[2], size[3]]) as usize,
                4,
            )
        }
        other => return Err(OutsideBinaryMarkerScope(other)),
    };
    let original = rest[header..].get(..len).ok_or(Truncated)?;
    let kind = if original.is_empty() {
        ContractKind::Empty
    } else if original.starts_with(&[0xef, 0x01]) {
        if original.len() != 23 {
            return Err(InvalidDesignatorLength);
        }
        if original[2] != 0 {
            return Err(InvalidDesignatorVersion);
        }
        ContractKind::Delegation(original[3..].try_into().expect("exactly 20 bytes"))
    } else {
        ContractKind::Legacy
    };
    Ok(ContractValue { original, kind })
}

impl PersistentShardKvStore {
    /// Read the prefixed key on the default column family of the offline EVM shard.
    pub fn read_contract_bin(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<ContractValue<'_>>, ContractReadError> {
        if self.shard() != RocksDbShard::EvmState {
            return Err(ContractReadError::WrongShard);
        }
        let key = DbKind::EvmStateContracts.prefixed_key(hash);
        self.get("default", &key)
            .map(decode_contract_bin)
            .transpose()
    }
}
