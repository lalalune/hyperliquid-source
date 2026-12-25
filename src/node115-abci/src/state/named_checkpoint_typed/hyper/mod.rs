//! Exchange field 31, named HyperEvm from #115 0x33b8530 and 0x5673ff0.
//! The wire stores a database marker, a block hash map and sealed Reth115
//! blocks. No database handle, execution state or transaction cache is saved.
//! See RE-009-node115-abci-hyper-checkpoint for the three writer comparisons.

use std::collections::{BTreeMap, BTreeSet};

use node115_checkpoint_clock_text::time_producer::DateTime;

use super::super::state_guards::{BucketGuard, GuardError, body};
use super::super::state_maps::Wei;
use super::super::state_records::{Address, User, Value, refuse_byte};
use super::super::state_scalars::{Cursor, ScalarError, Unexpected};
use super::exchange::{Keys, named_record};
use super::locus::text;
use super::wire::{self, Encode, Writer};

mod admission;
#[path = "../../../../../node115-nested-certificate-decision/src/keccak.rs"]
mod keccak;
mod transaction;
pub use transaction::*;

#[cfg(test)]
mod tests;

/// A fixed-width binary string. Integers in these byte strings are big endian.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Fixed<const N: usize>(pub [u8; N]);

pub type Word = Fixed<32>;

/// Variable-length binary data, e.g. a transaction input or a header's extraData.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bytes(pub Vec<u8>);

fn binary<'a>(c: &mut Cursor<'a>) -> Result<&'a [u8], GuardError> {
    let marker = c.take(1)?[0];
    if !matches!(marker, 0xc4..=0xc6) {
        return Err(ScalarError::Marker(marker).into());
    }
    body(c, marker)
}

fn write_binary(data: &[u8], w: &mut Writer<'_>) -> wire::Result {
    let n = u32::try_from(data.len()).map_err(|_| ())?;
    match n {
        0..=255 => w.0.extend_from_slice(&[0xc4, n as u8]),
        256..=65535 => {
            w.0.push(0xc5);
            w.0.extend_from_slice(&(n as u16).to_be_bytes());
        }
        _ => {
            w.0.push(0xc6);
            w.0.extend_from_slice(&n.to_be_bytes());
        }
    }
    w.0.extend_from_slice(data);
    Ok(())
}

impl<const N: usize> Value for Fixed<N> {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        binary(c)?
            .try_into()
            .map(Self)
            .map_err(|_| GuardError::SliceLength)
    }
}

impl<const N: usize> Encode for Fixed<N> {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        write_binary(&self.0, w)
    }
}

impl Value for Bytes {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        Ok(Self(binary(c)?.to_vec()))
    }
}

impl Encode for Bytes {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        write_binary(&self.0, w)
    }
}

// Alloy quantities and ordinary MessagePack integers occupy different domains.
macro_rules! quantity {
    ($name:ident, $ty:ty) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $name(pub $ty);

        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                Ok(Self(<$ty>::from_be_bytes(Fixed::read(c, byte)?.0)))
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                write_binary(&self.0.to_be_bytes(), w)
            }
        }
    };
}
quantity!(Quantity, u64);
quantity!(GasPrice, u128);

macro_rules! integer {
    ($name:ident, $ty:ty) => {
        #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub struct $name(pub $ty);

        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                let n = u64::read(c, byte)?;
                <$ty>::try_from(n)
                    .map(Self)
                    .map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(n)).into())
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                u64::from(self.0).encode(w)
            }
        }
    };
}
integer!(Byte, u8);
integer!(DestinationChainId, u32);

fn expect(c: &mut Cursor<'_>, marker: u8) -> Result<(), GuardError> {
    let m = c.take(1)?[0];
    if m == marker {
        Ok(())
    } else {
        Err(ScalarError::Marker(m).into())
    }
}

fn variant(c: &mut Cursor<'_>, name: &str) -> Result<(), GuardError> {
    expect(c, 0x81)?;
    if text(c)? == name {
        Ok(())
    } else {
        Err(GuardError::UnknownVariant)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoEvmDb;

impl Value for NoEvmDb {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        variant(c, "NoEvmDb")?;
        expect(c, 0x80)?;
        Ok(Self)
    }
}

impl Encode for NoEvmDb {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.map(1)?;
        w.text("NoEvmDb")?;
        w.map(0)
    }
}

named_record!(EvmState {
    evm_db: NoEvmDb = "evm_db",
    block_hashes: BTreeMap<Word, Word> = "block_hashes",
});

named_record!(Header {
    parent_hash: Word = "parentHash",
    ommers_hash: Word = "sha3Uncles",
    miner: Address = "miner",
    state_root: Word = "stateRoot",
    transactions_root: Word = "transactionsRoot",
    receipts_root: Word = "receiptsRoot",
    logs_bloom: Fixed<256> = "logsBloom",
    difficulty: Word = "difficulty",
    number: Quantity = "number",
    gas_limit: Quantity = "gasLimit",
    gas_used: Quantity = "gasUsed",
    timestamp: Quantity = "timestamp",
    extra_data: Bytes = "extraData",
    mix_hash: Word = "mixHash",
    nonce: Fixed<8> = "nonce",
    base_fee_per_gas: Option<Quantity> = "baseFeePerGas" or None,
    withdrawals_root: Option<Word> = "withdrawalsRoot" or None,
    blob_gas_used: Option<Quantity> = "blobGasUsed" or None,
    excess_blob_gas: Option<Quantity> = "excessBlobGas" or None,
    parent_beacon_block_root: Option<Word> = "parentBeaconBlockRoot" or None,
    requests_hash: Option<Word> = "requestsHash" or None,
    block_access_list_hash: Option<Word> = "blockAccessListHash" or None,
    slot_number: Option<Quantity> = "slotNumber" or None,
});

named_record!(SealedHeader {
    hash: Word = "hash",
    header: Header = "header",
});

named_record!(Withdrawal {
    index: Quantity = "index",
    validator_index: Quantity = "validatorIndex",
    address: Address = "address",
    amount: Quantity = "amount",
});

/// The block check at 0x41d5f1b rejects any nonzero ommer count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmptyOmmers;

impl Value for EmptyOmmers {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        expect(c, 0x90)?;
        Ok(Self)
    }
}

impl Encode for EmptyOmmers {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.array(0)
    }
}

named_record!(BlockBody {
    transactions: Vec<SignedTransaction> = "transactions",
    ommers: EmptyOmmers = "ommers",
    withdrawals: Option<Vec<Withdrawal>> = "withdrawals",
});

named_record!(Reth115 {
    header: SealedHeader = "header",
    body: BlockBody = "body",
});

/// The single variant at this slot. Check the supplied seal and roots on
/// both paths, so a caller edit cannot silently emit a bad block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Block(pub Reth115);

impl Value for Block {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        variant(c, "Reth115")?;
        let value = Reth115::read(c, None)?;
        if !value.is_valid() {
            return Err(ScalarError::InvalidValue(Unexpected::Map).into());
        }
        Ok(Self(value))
    }
}

impl Encode for Block {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        if !self.0.is_valid() {
            return Err(());
        }
        w.record([("Reth115", &self.0)])
    }
}

named_record!(Mempool {
    address_to_txs: BTreeMap<Address, Vec<(DateTime, SignedTransaction)>> = "address_to_txs",
    len: u64 = "len",
});

named_record!(BuildBlockContext {
    mempool: Mempool = "mempool",
    bucket_guard: BucketGuard = "bucket_guard",
    latest_block: Option<Block> = "latest_block",
});

named_record!(NativeTransfer {
    wei: Word = "wei",
    user: Address = "user",
});

named_record!(SendToEvmData {
    destination_recipient: Word = "destination_recipient",
    destination_chain_id: DestinationChainId = "destination_chain_id",
    gas_limit: u64 = "gas_limit",
    nonce: u64 = "nonce",
    data: Bytes = "data",
});

named_record!(Erc20Transfer {
    token: u64 = "token",
    system_address: Address = "system_address",
    contract: Address = "contract",
    wei: Word = "wei",
    user: Address = "user",
    send_to_evm_data: Option<SendToEvmData> = "send_to_evm_data",
});

named_record!(
    /// All 15 keys appear even when the transfer queues are empty or mrb is nil.
    HyperEvm {
        state2: EvmState = "state2",
        latest_block2: Block = "latest_block2",
        small_block_context: BuildBlockContext = "small_block_context",
        big_block_context: BuildBlockContext = "big_block_context",
        is_initialized: bool = "is_initialized",
        l1_to_evm_native_token_queue: Vec<NativeTransfer> = "l1_to_evm_native_token_queue",
        l1_to_evm_erc20_queue: Vec<Erc20Transfer> = "l1_to_evm_erc20_queue",
        l1_transfers_enabled: bool = "l1_transfers_enabled",
        disabled_core_writer_actions: BTreeSet<(Byte, u64)> = "disabled_core_writer_actions",
        put: BTreeMap<User, Wei> = "put",
        ul: bool = "ul",
        ub: Word = "ub",
        ft: Vec<Erc20Transfer> = "ft",
        mrb: Option<u64> = "mrb",
        dt: bool = "dt",
    }
);
