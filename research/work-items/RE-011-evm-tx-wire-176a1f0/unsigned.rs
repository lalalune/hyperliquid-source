// MIT. Transaction layout model. See README.md for field limits.
use std::sync::atomic::AtomicPtr;

pub struct Vtable {
    pub clone: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Bytes,
    pub to_vec: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub to_mut: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub is_unique: unsafe fn(&AtomicPtr<()>) -> bool,
    pub drop: unsafe fn(&mut AtomicPtr<()>, *const u8, usize),
}

pub struct Bytes {
    ptr: *const u8,
    len: usize,
    data: AtomicPtr<()>,
    vtable: &'static Vtable,
}
impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) {
        unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) }
    }
}

type B256 = [u8; 32];
pub enum TxKind {
    Create,
    Call(Address),
}
pub struct AccessListItem {
    pub address: Address,
    pub storage_keys: Vec<B256>,
}
type AccessList = Vec<AccessListItem>;
pub struct TxLegacyWire {
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}

pub struct TxEip2930Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}

pub struct TxEip1559Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}

pub struct TxEip4844Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub blob_versioned_hashes: Vec<B256>,
    pub max_fee_per_blob_gas: u128,
    pub input: Bytes,
}

pub struct TxEip7702<A> {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<A>,
    pub input: Bytes,
}

type TxEip7702Wire = TxEip7702<AuthorizationWire>;
pub enum TransactionWire {
    Legacy(TxLegacyWire),
    Eip2930(TxEip2930Wire),
    Eip1559(TxEip1559Wire),
    Eip4844(TxEip4844Wire),
    Eip7702(TxEip7702Wire),
}
pub struct TxLegacy {
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}

pub struct TxEip2930 {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}

pub struct TxEip1559 {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}

pub struct TxEip4844 {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub blob_versioned_hashes: Vec<B256>,
    pub max_fee_per_blob_gas: u128,
    pub input: Bytes,
}

type TxEip7702Node = TxEip7702<SignedAuthorization>;
pub enum Transaction {
    Legacy(TxLegacy),
    Eip2930(TxEip2930),
    Eip1559(TxEip1559),
    Eip4844(TxEip4844),
    Eip7702(TxEip7702Node),
}
impl From<TxLegacy> for TxLegacyWire {
    #[inline]
    fn from(t: TxLegacy) -> Self {
        TxLegacyWire {
            chain_id: t.chain_id,
            nonce: t.nonce,
            gas_price: t.gas_price,
            gas_limit: t.gas_limit,
            to: t.to,
            value: t.value,
            input: t.input,
        }
    }
}
impl From<TxEip2930> for TxEip2930Wire {
    #[inline]
    fn from(t: TxEip2930) -> Self {
        TxEip2930Wire {
            chain_id: t.chain_id,
            nonce: t.nonce,
            gas_price: t.gas_price,
            gas_limit: t.gas_limit,
            to: t.to,
            value: t.value,
            access_list: t.access_list,
            input: t.input,
        }
    }
}
impl From<TxEip1559> for TxEip1559Wire {
    #[inline]
    fn from(t: TxEip1559) -> Self {
        TxEip1559Wire {
            chain_id: t.chain_id,
            nonce: t.nonce,
            gas_limit: t.gas_limit,
            max_fee_per_gas: t.max_fee_per_gas,
            max_priority_fee_per_gas: t.max_priority_fee_per_gas,
            to: t.to,
            value: t.value,
            access_list: t.access_list,
            input: t.input,
        }
    }
}
impl From<TxEip4844> for TxEip4844Wire {
    #[inline]
    fn from(t: TxEip4844) -> Self {
        TxEip4844Wire {
            chain_id: t.chain_id,
            nonce: t.nonce,
            gas_limit: t.gas_limit,
            max_fee_per_gas: t.max_fee_per_gas,
            max_priority_fee_per_gas: t.max_priority_fee_per_gas,
            to: t.to,
            value: t.value,
            access_list: t.access_list,
            blob_versioned_hashes: t.blob_versioned_hashes,
            max_fee_per_blob_gas: t.max_fee_per_blob_gas,
            input: t.input,
        }
    }
}
impl From<TxEip7702Node> for TxEip7702Wire {
    #[inline]
    fn from(t: TxEip7702Node) -> Self {
        let TxEip7702Node {
            chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            to,
            value,
            access_list,
            authorization_list,
            input,
        } = t;
        TxEip7702Wire {
            chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            to,
            value,
            access_list,
            authorization_list: authorization_list.into_iter().map(Into::into).collect(),
            input,
        }
    }
}
#[no_mangle]
pub fn unsigned(t: Transaction) -> TransactionWire {
    match t {
        Transaction::Legacy(t) => TransactionWire::Legacy(t.into()),
        Transaction::Eip2930(t) => TransactionWire::Eip2930(t.into()),
        Transaction::Eip1559(t) => TransactionWire::Eip1559(t.into()),
        Transaction::Eip4844(t) => TransactionWire::Eip4844(t.into()),
        Transaction::Eip7702(t) => TransactionWire::Eip7702(t.into()),
    }
}

const _: () = {
    assert!(size_of::<Transaction>() == 224);
    assert!(size_of::<TransactionWire>() == 224);
};
