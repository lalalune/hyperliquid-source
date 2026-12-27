//! Stand-in Ethereum primitive and transaction types (layout model only). Parts adapted from bytes 1.11.1 (MIT), alloy-consensus 2.1.1 and alloy-eip7702 0.6.3 (MIT OR Apache-2.0); see the packet README.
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

#[repr(C)]
pub struct Header {
    pub a: [u64; 8],
    pub extra_data: Bytes,
    pub b: [u64; 84],
}
impl Header {
    /// Stand-in for the keccak header hash.
    #[inline(never)]
    pub fn hash_slow(&self) -> [u8; 32] {
        let mut h = [0u8; 32];
        for (i, x) in self.b.iter().enumerate() {
            h[i % 32] ^= *x as u8;
        }
        h
    }
}

#[derive(Clone, Copy)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: [u8; 20],
    pub amount: u64,
}

type Address = [u8; 20];
type U256 = [u64; 4];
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

pub struct SignedAuthorizationWire {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}

pub struct Authorization {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
}
pub struct SignedAuthorization {
    pub inner: Authorization,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}
impl From<SignedAuthorization> for SignedAuthorizationWire {
    fn from(a: SignedAuthorization) -> Self {
        Self {
            chain_id: a.inner.chain_id,
            address: a.inner.address,
            nonce: a.inner.nonce,
            y_parity: a.y_parity,
            r: a.r,
            s: a.s,
        }
    }
}
impl From<SignedAuthorizationWire> for SignedAuthorization {
    fn from(a: SignedAuthorizationWire) -> Self {
        Self {
            inner: Authorization {
                chain_id: a.chain_id,
                address: a.address,
                nonce: a.nonce,
            },
            y_parity: a.y_parity,
            r: a.r,
            s: a.s,
        }
    }
}
impl<A> TxEip7702<A> {
    fn map_auth<B: From<A>>(self) -> TxEip7702<B> {
        TxEip7702 {
            chain_id: self.chain_id,
            nonce: self.nonce,
            gas_limit: self.gas_limit,
            max_fee_per_gas: self.max_fee_per_gas,
            max_priority_fee_per_gas: self.max_priority_fee_per_gas,
            to: self.to,
            value: self.value,
            access_list: self.access_list,
            authorization_list: self
                .authorization_list
                .into_iter()
                .map(Into::into)
                .collect(),
            input: self.input,
        }
    }
}
type TxEip7702Wire = TxEip7702<SignedAuthorizationWire>;
pub enum TransactionWire {
    Legacy(TxLegacyWire),
    Eip2930(TxEip2930Wire),
    Eip1559(TxEip1559Wire),
    Eip4844(TxEip4844Wire),
    Eip7702(TxEip7702Wire),
}
pub struct Signature {
    pub y_parity: bool,
    pub r: U256,
    pub s: U256,
}

pub struct TransactionSignedWire {
    pub signature: Signature,
    pub transaction: TransactionWire,
}
pub struct Signed<T> {
    pub tx: T,
    pub signature: Signature,
    pub hash: std::sync::OnceLock<B256>,
}
pub enum TransactionSigned {
    Legacy(Signed<TxLegacyWire>),
    Eip2930(Signed<TxEip2930Wire>),
    Eip1559(Signed<TxEip1559Wire>),
    Eip4844(Signed<TxEip4844Wire>),
    Eip7702(Signed<TxEip7702<SignedAuthorization>>),
}

impl From<TransactionSigned> for TransactionSignedWire {
    #[inline(never)]
    fn from(t: TransactionSigned) -> Self {
        match t {
            TransactionSigned::Legacy(t) => Self {
                signature: t.signature,
                transaction: TransactionWire::Legacy(t.tx),
            },
            TransactionSigned::Eip2930(t) => Self {
                signature: t.signature,
                transaction: TransactionWire::Eip2930(t.tx),
            },
            TransactionSigned::Eip1559(t) => Self {
                signature: t.signature,
                transaction: TransactionWire::Eip1559(t.tx),
            },
            TransactionSigned::Eip4844(t) => Self {
                signature: t.signature,
                transaction: TransactionWire::Eip4844(t.tx),
            },
            TransactionSigned::Eip7702(t) => Self {
                signature: t.signature,
                transaction: TransactionWire::Eip7702(t.tx.map_auth()),
            },
        }
    }
}

impl From<TransactionSignedWire> for TransactionSigned {
    #[inline(never)]
    fn from(t: TransactionSignedWire) -> Self {
        match t.transaction {
            TransactionWire::Legacy(tx) => Self::Legacy(Signed {
                tx,
                signature: t.signature,
                hash: Default::default(),
            }),
            TransactionWire::Eip2930(tx) => Self::Eip2930(Signed {
                tx,
                signature: t.signature,
                hash: Default::default(),
            }),
            TransactionWire::Eip1559(tx) => Self::Eip1559(Signed {
                tx,
                signature: t.signature,
                hash: Default::default(),
            }),
            TransactionWire::Eip4844(tx) => Self::Eip4844(Signed {
                tx,
                signature: t.signature,
                hash: Default::default(),
            }),
            TransactionWire::Eip7702(tx) => Self::Eip7702(Signed {
                tx: tx.map_auth(),
                signature: t.signature,
                hash: Default::default(),
            }),
        }
    }
}

const _: () = {
    assert!(size_of::<SignedAuthorization>() == 136);
    assert!(size_of::<SignedAuthorizationWire>() == 128);
    assert!(size_of::<TransactionSigned>() == 336);
    assert!(size_of::<TransactionSignedWire>() == 304);
};
