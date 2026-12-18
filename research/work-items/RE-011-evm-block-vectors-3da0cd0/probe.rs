//! RE-011, node 115 EVM vector clone probes. MIT.
use std::sync::atomic::AtomicPtr;
#[repr(C)]
struct Vtable {
    clone: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> InnerBytes,
    to_vec: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    to_mut: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    unique: unsafe fn(&AtomicPtr<()>) -> bool,
    drop: unsafe fn(&mut AtomicPtr<()>, *const u8, usize),
}
pub struct InnerBytes {
    ptr: *const u8,
    len: usize,
    data: AtomicPtr<()>,
    vtable: &'static Vtable,
}
impl Drop for InnerBytes {
    #[inline]
    fn drop(&mut self) {
        unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) }
    }
}
impl Clone for InnerBytes {
    #[inline]
    fn clone(&self) -> Self {
        unsafe { (self.vtable.clone)(&self.data, self.ptr, self.len) }
    }
}
#[derive(Clone)]
#[repr(transparent)]
pub struct Bytes(InnerBytes);
type B256 = [u8; 32];
type B64 = [u8; 8];
type Address = [u8; 20];
type U256 = [u64; 4];
type Bloom = [u8; 256];
#[derive(Clone)]
pub struct Header {
    pub parent_hash: B256,
    pub ommers_hash: B256,
    pub beneficiary: Address,
    pub state_root: B256,
    pub transactions_root: B256,
    pub receipts_root: B256,
    pub logs_bloom: Bloom,
    pub difficulty: U256,
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Bytes,
    pub mix_hash: B256,
    pub nonce: B64,
    pub base_fee_per_gas: Option<u64>,
    pub withdrawals_root: Option<B256>,
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub parent_beacon_block_root: Option<B256>,
    pub requests_hash: Option<B256>,
    pub block_access_list_hash: Option<B256>,
    pub slot_number: Option<u64>,
}

#[derive(Clone)]
pub enum TxKind {
    Create,
    Call(Address),
}
#[derive(Clone)]
pub struct AccessListItem {
    pub address: Address,
    pub storage_keys: Vec<B256>,
}
type AccessList = Vec<AccessListItem>;
#[derive(Clone)]
pub struct TxLegacyWire {
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}

#[derive(Clone)]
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

#[derive(Clone)]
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

#[derive(Clone)]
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

#[derive(Clone)]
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

#[derive(Clone)]
pub struct Authorization {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
}
#[derive(Clone)]
pub struct SignedAuthorization {
    pub inner: Authorization,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}
#[derive(Clone)]
pub struct Signature {
    pub y_parity: bool,
    pub r: U256,
    pub s: U256,
}

#[derive(Clone)]
pub struct Signed<T> {
    pub tx: T,
    pub signature: Signature,
    pub hash: std::sync::OnceLock<B256>,
}
#[derive(Clone)]
pub enum TransactionSigned {
    Legacy(Signed<TxLegacyWire>),
    Eip2930(Signed<TxEip2930Wire>),
    Eip1559(Signed<TxEip1559Wire>),
    Eip4844(Signed<TxEip4844Wire>),
    Eip7702(Signed<TxEip7702<SignedAuthorization>>),
}

type Tx = TransactionSigned;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(AccessList::clone as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Vec<Tx>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Vec<Header>> as *const ());
    std::hint::black_box(Vec::<Header>::clone as *const ());
    std::hint::black_box(Vec::<Tx>::clone as *const ());
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Tx>() == 336);
    assert!(size_of::<SignedAuthorization>() == 136);
    assert!(size_of::<Header>() == 768);
    assert!(offset_of!(Header, extra_data) == 64);
    assert!(offset_of!(Header, logs_bloom) == 256);
    assert!(offset_of!(Header, withdrawals_root) == 636);
    assert!(offset_of!(InnerBytes, vtable) == 0);
    assert!(offset_of!(InnerBytes, data) == 24);
};
