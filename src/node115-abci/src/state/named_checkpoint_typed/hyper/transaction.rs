//! MessagePack transaction fields common to the mempool and the block body.
//! The outer signature is a three-item array. An EIP-7702 authorization
//! stores its parity as an ordinary MessagePack byte in a named map.

use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    pub r: Word,
    pub s: Word,
    pub y_parity: bool,
}

impl Value for Signature {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        expect(c, 0x93)?;
        let r = Word::read(c, None)?;
        let s = Word::read(c, None)?;
        let y_parity = match Quantity::read(c, None)?.0 {
            0 => false,
            1 => true,
            n => return Err(ScalarError::InvalidValue(Unexpected::Unsigned(n)).into()),
        };
        Ok(Self { r, s, y_parity })
    }
}

impl Encode for Signature {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.array(3)?;
        self.r.encode(w)?;
        self.s.encode(w)?;
        Quantity(u64::from(self.y_parity)).encode(w)
    }
}

named_record!(Access {
    address: Address = "address",
    storage_keys: Vec<Word> = "storageKeys",
});

named_record!(Authorization {
    chain_id: Word = "chainId",
    address: Address = "address",
    nonce: Quantity = "nonce",
    y_parity: Byte = "yParity",
    r: Word = "r",
    s: Word = "s",
});

named_record!(Legacy {
    chain_id: Option<Quantity> = "chainId" or None,
    nonce: Quantity = "nonce",
    gas_price: GasPrice = "gasPrice",
    gas: Quantity = "gas",
    to: Option<Address> = "to",
    value: Word = "value",
    input: Bytes = "input",
});

named_record!(Eip2930 {
    chain_id: Quantity = "chainId",
    nonce: Quantity = "nonce",
    gas_price: GasPrice = "gasPrice",
    gas: Quantity = "gas",
    to: Option<Address> = "to",
    value: Word = "value",
    access_list: Vec<Access> = "accessList",
    input: Bytes = "input",
});

named_record!(Eip1559 {
    chain_id: Quantity = "chainId",
    nonce: Quantity = "nonce",
    gas: Quantity = "gas",
    max_fee_per_gas: GasPrice = "maxFeePerGas",
    max_priority_fee_per_gas: GasPrice = "maxPriorityFeePerGas",
    to: Option<Address> = "to",
    value: Word = "value",
    access_list: Vec<Access> = "accessList",
    input: Bytes = "input",
});

named_record!(Eip4844 {
    chain_id: Quantity = "chainId",
    nonce: Quantity = "nonce",
    gas: Quantity = "gas",
    max_fee_per_gas: GasPrice = "maxFeePerGas",
    max_priority_fee_per_gas: GasPrice = "maxPriorityFeePerGas",
    to: Address = "to",
    value: Word = "value",
    access_list: Vec<Access> = "accessList",
    blob_versioned_hashes: Vec<Word> = "blobVersionedHashes",
    max_fee_per_blob_gas: GasPrice = "maxFeePerBlobGas",
    input: Bytes = "input",
});

named_record!(Eip7702 {
    chain_id: Quantity = "chainId",
    nonce: Quantity = "nonce",
    gas: Quantity = "gas",
    max_fee_per_gas: GasPrice = "maxFeePerGas",
    max_priority_fee_per_gas: GasPrice = "maxPriorityFeePerGas",
    to: Address = "to",
    value: Word = "value",
    access_list: Vec<Access> = "accessList",
    authorization_list: Vec<Authorization> = "authorizationList",
    input: Bytes = "input",
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Transaction {
    Legacy(Legacy),
    Eip2930(Eip2930),
    Eip1559(Eip1559),
    Eip4844(Eip4844),
    Eip7702(Eip7702),
}

impl Value for Transaction {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        expect(c, 0x81)?;
        Ok(match text(c)? {
            "Legacy" => Self::Legacy(Legacy::read(c, None)?),
            "Eip2930" => Self::Eip2930(Eip2930::read(c, None)?),
            "Eip1559" => Self::Eip1559(Eip1559::read(c, None)?),
            "Eip4844" => Self::Eip4844(Eip4844::read(c, None)?),
            "Eip7702" => Self::Eip7702(Eip7702::read(c, None)?),
            _ => return Err(GuardError::UnknownVariant),
        })
    }
}

impl Encode for Transaction {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Legacy(tx) => w.record([("Legacy", tx)]),
            Self::Eip2930(tx) => w.record([("Eip2930", tx)]),
            Self::Eip1559(tx) => w.record([("Eip1559", tx)]),
            Self::Eip4844(tx) => w.record([("Eip4844", tx)]),
            Self::Eip7702(tx) => w.record([("Eip7702", tx)]),
        }
    }
}

named_record!(SignedTransaction {
    signature: Signature = "signature",
    transaction: Transaction = "transaction",
});
