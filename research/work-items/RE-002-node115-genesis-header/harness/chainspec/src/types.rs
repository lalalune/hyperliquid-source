use alloy_primitives::{Address, Bloom, Bytes, B256, B64, U256};
use alloy_trie::EMPTY_ROOT_HASH;
use genesis::*;
use once_cell::sync::OnceCell;
use std::collections::BTreeMap;
pub const EMPTY_OMMER_ROOT_HASH: B256 = alloy_primitives::b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");
pub const EMPTY_REQUESTS_HASH: B256 = alloy_primitives::b256!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
/// keccak256(rlp([])), the same value as the empty ommers hash.
pub const EMPTY_BLOCK_ACCESS_LIST_HASH: B256 = EMPTY_OMMER_ROOT_HASH;

/// 0x300-byte block header.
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
    pub hash_x: Option<B256>,
    pub word_x: Option<u64>,
}

impl Default for Header {
    fn default() -> Self {
        Self {
            parent_hash: Default::default(),
            ommers_hash: EMPTY_OMMER_ROOT_HASH,
            beneficiary: Default::default(),
            state_root: EMPTY_ROOT_HASH,
            transactions_root: EMPTY_ROOT_HASH,
            receipts_root: EMPTY_ROOT_HASH,
            logs_bloom: Default::default(),
            difficulty: Default::default(),
            number: 0,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            mix_hash: Default::default(),
            nonce: B64::ZERO,
            base_fee_per_gas: None,
            withdrawals_root: None,
            blob_gas_used: None,
            excess_blob_gas: None,
            parent_beacon_block_root: None,
            requests_hash: None,
            hash_x: None,
            word_x: None,
        }
    }
}

/// Header plus a lazily computed hash: COMPLETE state 2 and Some(hash) once sealed.
pub struct SealedHeader {
    pub hash: OnceCell<B256>,
    pub header: Header,
}

impl SealedHeader {
    #[inline]
    pub fn new_unhashed(header: Header) -> Self {
        Self { header, hash: Default::default() }
    }

    #[inline(never)]
    pub fn seal_slow(header: Header) -> Self {
        let hash = unsafe { crate::hash_slow(&header) };
        Self { header, hash: hash.into() }
    }
}

impl Default for SealedHeader {
    #[inline]
    fn default() -> Self {
        Self::seal_slow(Header::default())
    }
}

#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedChain {
    Mainnet = 1,
    Sepolia = 11_155_111,
    Hyperliquid = 999,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainKind {
    Named(NamedChain),
    Id(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chain(pub ChainKind);

impl Default for Chain {
    fn default() -> Self {
        Chain(ChainKind::Named(NamedChain::Mainnet))
    }
}

/// 56-byte activation condition; TTD keeps its Option tag at +0 as the niche.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkCondition {
    Block(u64),
    TTD { activation_block_number: u64, fork_block: Option<u64>, total_difficulty: U256 },
    Timestamp(u64),
    Never,
}

pub trait Hardfork: Send + Sync + 'static {
    fn name(&self) -> &'static str;
}

#[derive(Clone, Copy, Debug)]
pub enum EthereumHardfork {
    Frontier,
    Homestead,
    London,
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
    Amsterdam,
}

impl EthereumHardfork {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Frontier => "Frontier",
            Self::Homestead => "Homestead",
            Self::London => "London",
            Self::Paris => "Paris",
            Self::Shanghai => "Shanghai",
            Self::Cancun => "Cancun",
            Self::Prague => "Prague",
            Self::Osaka => "Osaka",
            Self::Amsterdam => "Amsterdam",
        }
    }
}

impl Hardfork for EthereumHardfork {
    fn name(&self) -> &'static str {
        EthereumHardfork::name(self)
    }
}

#[derive(Default)]
pub struct ChainHardforks {
    pub forks: Vec<(Box<dyn Hardfork>, ForkCondition)>,
    pub map: BTreeMap<&'static str, ForkCondition>,
}

impl ChainHardforks {
    pub fn get<H: Hardfork>(&self, fork: H) -> Option<ForkCondition> {
        self.map.get(fork.name()).copied()
    }
    pub fn fork<H: Hardfork>(&self, fork: H) -> ForkCondition {
        self.get(fork).unwrap_or(ForkCondition::Never)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseFeeParams {
    pub max_change_denominator: u128,
    pub elasticity_multiplier: u128,
}

impl BaseFeeParams {
    pub const fn ethereum() -> Self {
        Self { max_change_denominator: 8, elasticity_multiplier: 2 }
    }
}

pub struct ForkBaseFeeParams(pub Vec<(Box<dyn Hardfork>, BaseFeeParams)>);

pub enum BaseFeeParamsKind {
    Constant(BaseFeeParams),
    Variable(ForkBaseFeeParams),
}

pub struct BlobScheduleBlobParams {
    pub cancun: BlobParams,
    pub prague: BlobParams,
    pub osaka: BlobParams,
    pub scheduled: Vec<(u64, BlobParams)>,
}

impl Default for BlobScheduleBlobParams {
    fn default() -> Self {
        Self {
            cancun: BlobParams::cancun(),
            prague: BlobParams::prague(),
            osaka: BlobParams::osaka(),
            scheduled: Default::default(),
        }
    }
}

pub struct DepositContract {
    pub address: Address,
    pub block: u64,
    pub topic: B256,
}

pub const MAINNET_PRUNE_DELETE_LIMIT: usize = 20_000;

pub struct ChainSpec {
    pub chain: Chain,
    pub genesis: Genesis,
    pub genesis_header: SealedHeader,
    pub paris_block_and_final_difficulty: Option<(u64, U256)>,
    pub hardforks: ChainHardforks,
    pub deposit_contract: Option<DepositContract>,
    pub base_fee_params: BaseFeeParamsKind,
    pub prune_delete_limit: usize,
    pub blob_params: BlobScheduleBlobParams,
}

impl Default for ChainSpec {
    fn default() -> Self {
        Self {
            chain: Default::default(),
            genesis: Default::default(),
            genesis_header: Default::default(),
            paris_block_and_final_difficulty: Default::default(),
            hardforks: Default::default(),
            deposit_contract: Default::default(),
            base_fee_params: BaseFeeParamsKind::Constant(BaseFeeParams::ethereum()),
            prune_delete_limit: MAINNET_PRUNE_DELETE_LIMIT,
            blob_params: Default::default(),
        }
    }
}

#[derive(Default)]
pub struct ChainSpecBuilder {
    pub chain: Option<Chain>,
    pub genesis: Option<Genesis>,
    pub hardforks: ChainHardforks,
}

impl ForkCondition {
    pub const fn active_at_block(&self, current_block: u64) -> bool {
        matches!(self, Self::Block(block) | Self::TTD { activation_block_number: block, .. } if current_block >= *block)
    }
    pub const fn active_at_timestamp(&self, timestamp: u64) -> bool {
        matches!(self, Self::Timestamp(time) if timestamp >= *time)
    }
}

impl Default for ForkCondition {
    fn default() -> Self {
        Self::Never
    }
}
