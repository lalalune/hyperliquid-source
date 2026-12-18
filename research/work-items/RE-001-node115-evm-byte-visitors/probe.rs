//! Layout probe adapted from RE-011-alt-evm-decoders (MIT). No transaction behavior.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::Deserialize;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedAuthorizationWire {
    chain_id: [u64; 4],
    address: [u8; 20],
    nonce: u64,
    y_parity: u8,
    r: [u64; 4],
    s: [u64; 4],
}
#[derive(Deserialize)]
#[serde(from = "Vec<u8>")]
struct Payload(bytes::Bytes);
impl From<Vec<u8>> for Payload {
    fn from(x: Vec<u8>) -> Self {
        Self(x.into())
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Header {
    parent_hash: [u8; 32],
    #[serde(rename = "sha3Uncles")]
    ommers_hash: [u8; 32],
    #[serde(rename = "miner")]
    beneficiary: [u8; 20],
    state_root: [u8; 32],
    transactions_root: [u8; 32],
    receipts_root: [u8; 32],
    logs_bloom: [[u8; 32]; 8],
    difficulty: [u64; 4],
    number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: Payload,
    mix_hash: [u8; 32],
    nonce: [u8; 8],
    base_fee_per_gas: Option<u64>,
    withdrawals_root: Option<[u8; 32]>,
    blob_gas_used: Option<u64>,
    excess_blob_gas: Option<u64>,
    parent_beacon_block_root: Option<[u8; 32]>,
    requests_hash: Option<[u8; 32]>,
    block_access_list_hash: Option<[u8; 32]>,
    slot_number: Option<u64>,
}
const _: [(); 64] = [(); std::mem::offset_of!(Header, extra_data)];
const _: [(); 128] = [(); size_of::<SignedAuthorizationWire>()];
const _: [(); 768] = [(); size_of::<Header>()];
pub fn exercise(bytes: &[u8]) {
    drop(std::hint::black_box(rmp_serde::from_slice::<
        Vec<SignedAuthorizationWire>,
    >(bytes)));
    drop(std::hint::black_box(rmp_serde::from_slice::<Vec<Header>>(
        bytes,
    )));
}
