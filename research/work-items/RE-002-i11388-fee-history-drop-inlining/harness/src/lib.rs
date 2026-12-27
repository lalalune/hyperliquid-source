//! Model of the node #115 `eth_feeHistory` future poll at 0x2a1fd20 (8,013 bytes).
//! Three nested coroutines are polled in that one function: a boxed block at
//! `evm_rpc/src/evm_rpc.rs:421:32`, the fee-history coroutine at
//! `evm_rpc/src/reth_rpc_helpers_copied.rs:36:29` and a block-range coroutine at
//! `evm_rpc/src/evm_rpc.rs:514:39`. The reward rows come from the inlined
//! `z_forks/reth-rpc-eth-types/src/fee_history.rs` percentile routine.
//! Types and fee helpers follow reth and alloy (MIT OR Apache-2.0, see the README); layouts are chosen so that
//! rustc 1.95 gives the offsets #115 reads (asserted below).
#![allow(dead_code, clippy::all)]

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::mem::MaybeUninit;

#[path = "../z_forks/reth-rpc-eth-types/src/fee_history.rs"]
pub mod fee_history;
#[path = "../evm_rpc/src/reth_rpc_helpers_copied.rs"]
pub mod helpers;
#[path = "../evm_rpc/src/evm_rpc.rs"]
pub mod evm_rpc;

// ---------------------------------------------------------------- request values

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockNumberOrTag {
    Latest,
    Finalized,
    Safe,
    Earliest,
    Pending,
    Number(u64),
}

impl BlockNumberOrTag {
    #[inline]
    pub const fn is_pending(&self) -> bool {
        matches!(self, Self::Pending)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RpcBlockHash {
    pub block_hash: [u8; 32],
    pub require_canonical: Option<bool>,
}

#[derive(Clone, Copy, Debug)]
pub enum BlockId {
    Hash(RpcBlockHash),
    Number(BlockNumberOrTag),
}

impl From<BlockNumberOrTag> for BlockId {
    #[inline]
    fn from(n: BlockNumberOrTag) -> Self {
        BlockId::Number(n)
    }
}

/// One-limb unsigned integer as parsed from the request (`block_count`).
#[derive(Clone, Copy, Debug)]
pub struct U64(pub [u64; 1]);

impl U64 {
    #[inline]
    pub fn to(&self) -> u64 {
        self.0[0]
    }
}

// ---------------------------------------------------------------- errors

/// 37-variant error (`Ok` of `Result<Vec<u128>, EthApiError>` is tag 0x25 in #115).
#[derive(Debug)]
pub enum EthApiError {
    E00,
    E01,
    E02,
    E03(String),
    HeaderNotFound(BlockId),
    HeaderRangeNotFound(BlockId, BlockId),
    E06([u8; 32]),
    E07(u128, u64),
    E08,
    InvalidBlockRange,
    E0a(String),
    E0b,
    E0c,
    E0d,
    E0e,
    E0f,
    E10(Vec<String>),
    E11(String),
    E12(std::sync::Arc<u64>),
    E13(Box<str>),
    E14,
    E15,
    E16,
    InvalidRewardPercentiles,
    E18,
    E19,
    E1a,
    E1b(Box<dyn std::error::Error + Send + Sync>),
    E1c,
    E1d,
    E1e(String, String, [u64; 5]),
    E1f,
    E20,
    E21,
    E22,
    E23(Vec<u64>),
    E24(Box<dyn std::error::Error + Send + Sync>),
}

/// The node's request error: the reth error plus three of its own (tags 0x25..0x27).
#[derive(Debug)]
pub enum HlErr {
    Eth(EthApiError),
    Internal(String),
    Limit(String),
    Other(Box<dyn std::error::Error + Send + Sync>),
}

impl From<EthApiError> for HlErr {
    #[inline]
    fn from(e: EthApiError) -> Self {
        HlErr::Eth(e)
    }
}

/// Error of the height reader 0x2a21c70 (`Ok` is tag 3).
#[derive(Debug)]
pub enum BnKind {
    A,
    B(Box<str>),
    C,
}

#[derive(Debug)]
pub struct BnError {
    pub kind: BnKind,
    pub data: Option<String>,
}

/// JSON-RPC error object produced by the conversion behind GOT 0x64e2230.
pub struct ErrorObject(pub [u64; 15]);

// ---------------------------------------------------------------- result

#[derive(Debug, Default)]
pub struct FeeHistory {
    pub base_fee_per_gas: Vec<u128>,
    pub gas_used_ratio: Vec<f64>,
    pub base_fee_per_blob_gas: Vec<u128>,
    pub blob_gas_used_ratio: Vec<f64>,
    pub reward: Option<Vec<Vec<u128>>>,
    pub oldest_block: u64,
}

// ---------------------------------------------------------------- stored rows

#[derive(Clone, Debug)]
pub struct Log {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Receipt {
    pub logs: Vec<Log>,
    pub cumulative_gas_used: u64,
    pub success: bool,
    pub tx_type: u8,
}

pub struct Tx {
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: Option<u128>,
    pub input: Vec<u8>,
    pub access_list: Vec<[u8; 52]>,
    pub rest: [u64; 30],
}

impl Tx {
    #[inline]
    pub fn effective_tip_per_gas(&self, base_fee: u64) -> Option<u128> {
        let base_fee = base_fee as u128;
        if self.max_fee_per_gas < base_fee {
            return None;
        }
        let fee = self.max_fee_per_gas - base_fee;
        Some(match self.max_priority_fee_per_gas {
            Some(p) => fee.min(p),
            None => fee,
        })
    }
}

/// Header part of a stored row (offsets as #115 reads them).
#[repr(C)]
pub struct Header {
    pub base_fee_per_gas: Option<u64>,
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub hashes: [u8; 0x1e0],
    pub extra_data: Vec<u8>,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub rest: [u64; 30],
}

/// One stored block with its receipts (0x3e0 bytes).
#[repr(C)]
pub struct Block {
    pub header: Header,
    pub transactions: Vec<Tx>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Vec<[u64; 5]>>,
    pub receipts: Vec<Receipt>,
    pub senders: Vec<[u8; 20]>,
    pub tail: [u64; 7],
}

// ---------------------------------------------------------------- chain spec

#[derive(Clone, Copy, Debug)]
pub struct BaseFeeParams {
    pub max_change_denominator: u128,
    pub elasticity_multiplier: u128,
}

impl BaseFeeParams {
    #[inline]
    pub const fn ethereum() -> Self {
        Self { max_change_denominator: 8, elasticity_multiplier: 2 }
    }
}

pub trait Hardfork {
    fn type_id_(&self) -> u64;
    fn clone_box_raw(&self) -> *mut ();
    fn name(&self) -> &'static str;
}

impl Clone for Box<dyn Hardfork> {
    #[inline]
    fn clone(&self) -> Self {
        let mut fat: *const dyn Hardfork = &**self;
        let raw = (**self).clone_box_raw();
        unsafe {
            *(&mut fat as *mut *const dyn Hardfork as *mut *mut ()) = raw;
            Box::from_raw(fat as *mut dyn Hardfork)
        }
    }
}

pub struct ForkBaseFeeParams(pub Vec<(Box<dyn Hardfork>, BaseFeeParams)>);

pub enum BaseFeeParamsKind {
    Constant(BaseFeeParams),
    Variable(ForkBaseFeeParams),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ForkCondition {
    Block(u64),
    TTD { fork_block: Option<u64>, activation_block_number: u64, total_difficulty: [u64; 4] },
    Timestamp(u64),
    #[default]
    Never,
}

impl ForkCondition {
    #[inline]
    pub const fn active_at_timestamp(&self, timestamp: u64) -> bool {
        matches!(self, Self::Timestamp(time) if timestamp >= *time)
    }
}

pub struct ChainHardforks {
    pub forks: Vec<(Box<dyn Hardfork>, ForkCondition)>,
    pub map: Vec<(&'static str, ForkCondition)>,
}

impl ChainHardforks {
    /// 0x2692260 in #115.
    #[inline(never)]
    pub fn get(&self, fork: Box<dyn Hardfork>) -> Option<ForkCondition> {
        let name = fork.name();
        self.map.iter().find(|(n, _)| *n == name).map(|(_, c)| *c)
    }

    #[inline]
    pub fn fork(&self, fork: Box<dyn Hardfork>) -> ForkCondition {
        self.get(fork).unwrap_or_default()
    }

    #[inline]
    pub fn is_fork_active_at_timestamp(&self, fork: Box<dyn Hardfork>, timestamp: u64) -> bool {
        self.fork(fork).active_at_timestamp(timestamp)
    }
}

#[repr(C)]
pub struct ChainSpec {
    pub head: [u64; 0xdc],
    pub base_fee_params: BaseFeeParamsKind,
    pub hardforks: ChainHardforks,
    pub tail: [u64; 32],
}

impl ChainSpec {
    #[inline]
    pub fn base_fee_params_at_timestamp(&self, timestamp: u64) -> BaseFeeParams {
        match self.base_fee_params {
            BaseFeeParamsKind::Constant(bf_params) => bf_params,
            BaseFeeParamsKind::Variable(ForkBaseFeeParams(ref bf_params)) => {
                for (fork, params) in bf_params.iter().rev() {
                    if self.hardforks.is_fork_active_at_timestamp(fork.clone(), timestamp) {
                        return *params;
                    }
                }
                bf_params.first().map(|(_, params)| *params).unwrap_or(BaseFeeParams::ethereum())
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BlobParams {
    pub update_fraction: u128,
    pub min_blob_fee: u128,
    pub target_blob_count: u64,
    pub max_blob_count: u64,
    pub max_blobs_per_tx: u64,
    pub blob_base_cost: u64,
}

impl BlobParams {
    #[inline]
    pub const fn cancun() -> Self {
        Self {
            update_fraction: 3338477,
            min_blob_fee: 1,
            target_blob_count: 3,
            max_blob_count: 6,
            max_blobs_per_tx: 6,
            blob_base_cost: 0,
        }
    }

    #[inline]
    pub const fn max_blob_gas_per_block(&self) -> u64 {
        self.max_blob_count * 131072
    }

    #[inline]
    pub fn calc_blob_fee(&self, excess_blob_gas: u64) -> u128 {
        fake_exponential(self.min_blob_fee, excess_blob_gas as u128, self.update_fraction)
    }
}

/// Local copy of the blob-fee exponential (direct call 0x14258d0 in #115).
#[inline(never)]
pub fn fake_exponential(factor: u128, numerator: u128, denominator: u128) -> u128 {
    let mut i = 1u128;
    let mut output = 0u128;
    let mut acc = factor * denominator;
    while acc > 0 {
        output += acc;
        acc = (acc * numerator) / (denominator * i);
        i += 1;
    }
    output / denominator
}

impl Header {
    #[inline]
    pub fn blob_fee(&self, blob_params: BlobParams) -> Option<u128> {
        Some(blob_params.calc_blob_fee(self.excess_blob_gas?))
    }

    #[inline]
    pub fn next_block_base_fee(&self, base_fee_params: BaseFeeParams) -> Option<u64> {
        Some(unsafe {
            calc_next_block_base_fee(
                self.gas_used,
                self.gas_limit,
                self.base_fee_per_gas?,
                base_fee_params.max_change_denominator,
                base_fee_params.elasticity_multiplier,
            )
        })
    }

    #[inline]
    pub fn maybe_next_block_blob_fee(&self, blob_params: Option<BlobParams>) -> Option<u128> {
        let blob_params = blob_params?;
        Some(blob_params.calc_blob_fee(unsafe { next_block_excess_blob_gas(self, blob_params) }?))
    }
}

// ---------------------------------------------------------------- node state

#[repr(C)]
pub struct Ctx {
    pub head: [u64; 0x7d],
    pub chain: u32,
    pub tail: [u64; 32],
}

pub struct Ext {
    pub inner: *const u8,
}

// The table triple is defined in the separate `ext` crate (experiment of this packet).
pub use ext::{Table, Tables};

#[derive(Clone, Copy, Debug)]
pub enum IpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// 0x2a21c70 in #115 (the `eth_blockNumber` reader).
#[inline(never)]
pub fn block_number(ctx: &Ctx) -> Result<u64, BnError> {
    if ctx.chain == 7 {
        return Err(BnError { kind: BnKind::B(String::from("x").into_boxed_str()), data: None });
    }
    Ok(ctx.head[3])
}

/// 0x2a06530 in #115.
#[inline(never)]
pub fn lookup(ctx: &Ctx, ext: *const u8) -> Result<(Tables, IpAddr), HlErr> {
    unsafe { ext_lookup(ctx, ext) }
}

// ---------------------------------------------------------------- range future (poll 0x2a0acc0)

#[repr(C)]
pub struct RangeFut<'a> {
    pub awaitee: MaybeUninit<[u64; 26]>,
    pub start: u64,
    pub end: u64,
    pub scratch: MaybeUninit<u64>,
    pub tables: &'a Tables,
    pub state: u8,
    pub ip: IpAddr,
}

pub trait TablesRange {
    fn range(&self, start: u64, end: u64, ip: IpAddr) -> RangeFut<'_>;
}
impl TablesRange for Tables {
    #[inline]
    fn range(&self, start: u64, end: u64, ip: IpAddr) -> RangeFut<'_> {
        RangeFut {
            awaitee: MaybeUninit::uninit(),
            start,
            end,
            scratch: MaybeUninit::uninit(),
            tables: self,
            state: 0,
            ip,
        }
    }
}

/// 0x29e7380 in #115.
#[inline(never)]
pub fn drop_range_awaitee(f: &mut RangeFut<'_>) {
    unsafe { ext_drop_range(f as *mut RangeFut<'_> as *mut u8) }
}

impl Drop for RangeFut<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.state == 3 {
            drop_range_awaitee(self);
        }
    }
}

impl<'a> Future for RangeFut<'a> {
    type Output = Result<Vec<Block>, HlErr>;
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        unsafe { ext_poll_range(self.get_unchecked_mut() as *mut RangeFut<'a> as *mut u8, cx) }
    }
}

// ---------------------------------------------------------------- other crates (GOT calls)

unsafe extern "Rust" {
    #[link_name = "fh_calc_next_block_base_fee"]
    pub fn calc_next_block_base_fee(gas_used: u64, gas_limit: u64, base_fee: u64, d: u128, e: u128) -> u64;
    #[link_name = "fh_next_block_excess_blob_gas"]
    pub fn next_block_excess_blob_gas(header: &Header, params: BlobParams) -> Option<u64>;
    #[link_name = "fh_chain_spec"]
    fn ext_chain_spec(chain: u32) -> &'static std::sync::Arc<ChainSpec>;
    #[link_name = "fh_into_rpc_err"]
    pub fn into_rpc_err(e: HlErr) -> ErrorObject;
    #[link_name = "fh_ext_lookup"]
    fn ext_lookup(ctx: &Ctx, ext: *const u8) -> Result<(Tables, IpAddr), HlErr>;
    #[link_name = "fh_ext_poll_range"]
    fn ext_poll_range(f: *mut u8, cx: &mut Context<'_>) -> Poll<Result<Vec<Block>, HlErr>>;
    #[link_name = "fh_ext_drop_range"]
    fn ext_drop_range(f: *mut u8);
}

/// Chain spec of a chain id (GOT 0x64e2200 -> 0x46f3eb0 in #115).
#[inline]
pub fn chain_spec(chain: u32) -> &'static std::sync::Arc<ChainSpec> {
    unsafe { ext_chain_spec(chain) }
}

impl From<HlErr> for ErrorObject {
    #[inline]
    fn from(e: HlErr) -> Self {
        unsafe { into_rpc_err(e) }
    }
}

// ---------------------------------------------------------------- layout checks

const _: () = {
    use std::mem::{offset_of as o, size_of as s};
    assert!(s::<BlockNumberOrTag>() == 16);
    assert!(s::<EthApiError>() == 0x60 && s::<HlErr>() == 0x60);
    assert!(s::<FeeHistory>() == 0x80 && o!(FeeHistory, oldest_block) == 0x78);
    assert!(o!(FeeHistory, gas_used_ratio) == 0x18 && o!(FeeHistory, reward) == 0x60);
    assert!(s::<Receipt>() == 0x28 && o!(Receipt, cumulative_gas_used) == 0x18);
    assert!(s::<Tx>() == 0x150);
    assert!(s::<Block>() == 0x3e0);
    assert!(o!(Block, header) == 0);
    assert!(o!(Header, base_fee_per_gas) == 0 && o!(Header, blob_gas_used) == 0x10);
    assert!(o!(Header, excess_blob_gas) == 0x20 && o!(Header, gas_limit) == 0x228);
    assert!(o!(Header, gas_used) == 0x230 && o!(Header, timestamp) == 0x238);
    assert!(o!(Ctx, chain) == 0x3e8);
    assert!(o!(ChainSpec, base_fee_params) == 0x6e0 && o!(ChainSpec, hardforks) == 0x710);
    assert!(s::<BaseFeeParamsKind>() == 0x30 && s::<(Box<dyn Hardfork>, BaseFeeParams)>() == 0x30);
    assert!(s::<Option<ForkCondition>>() == 0x38);
    assert!(s::<BlobParams>() == 0x40);
    assert!(s::<Tables>() == 0x78 && s::<IpAddr>() == 17);
    assert!(s::<RangeFut<'static>>() == 0x108 && o!(RangeFut<'static>, start) == 0xd0);
    assert!(o!(RangeFut<'static>, tables) == 0xe8 && o!(RangeFut<'static>, state) == 0xf0);
    assert!(o!(RangeFut<'static>, ip) == 0xf1);
};

/// Other users of the table triple in the node (several RPC handlers drop one).
#[inline(never)]
pub fn other_tables_users(ctx: &Ctx, ext: *const u8) -> u64 {
    let mut n = 0;
    for _ in 0..ctx.chain {
        if let Ok((t, _)) = lookup(ctx, ext) {
            n += t.blocks.prefix.len() as u64;
        }
    }
    if let Ok((t, _)) = lookup(ctx, ext.wrapping_add(1)) {
        n += t.receipts.prefix.len() as u64;
    }
    n
}
