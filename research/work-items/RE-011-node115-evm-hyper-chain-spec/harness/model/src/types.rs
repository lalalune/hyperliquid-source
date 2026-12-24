//! Independent MIT layout model of the data the #115 chain-spec builder at 0x5bccf90
//! moves and default-initialises (copied from RE-002-i11388-chainspec-builder; this copy adds the
//! full EthereumHardfork list, Chain::from_id, ChainHardforks::insert and the builder setters). Shapes come from the target's loads, stores, drop glue
//! and memcpy sizes; names are inferences.

use bytes::Bytes;
use once_cell::sync::OnceCell;
use std::collections::BTreeMap;

/// Fixed-size byte string whose default is the constant zero value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct FixedBytes<const N: usize>(pub [u8; N]);
impl<const N: usize> FixedBytes<N> {
    pub const ZERO: Self = Self([0u8; N]);
}
impl<const N: usize> Default for FixedBytes<N> {
    #[inline]
    fn default() -> Self {
        Self::ZERO
    }
}

pub type B256 = FixedBytes<32>;
pub type B64 = FixedBytes<8>;
pub type Address = FixedBytes<20>;
pub type Bloom = FixedBytes<256>;

/// 256-bit integer as four little-endian limbs; the default is the constant zero.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct U256 {
    pub limbs: [u64; 4],
}
impl U256 {
    pub const ZERO: Self = Self { limbs: [0; 4] };
}
impl Default for U256 {
    #[inline]
    fn default() -> Self {
        Self::ZERO
    }
}

pub const EMPTY_OMMER_ROOT_HASH: B256 = FixedBytes([
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a,
    0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
]);
pub const EMPTY_ROOT_HASH: B256 = FixedBytes([
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
]);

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
        let hash = unsafe { super::hash_slow(&header) };
        Self { header, hash: hash.into() }
    }
}

impl Default for SealedHeader {
    #[inline]
    fn default() -> Self {
        Self::seal_slow(Header::default())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobParams {
    pub target_blob_count: u64,
    pub max_blob_count: u64,
    pub update_fraction: u128,
    pub min_blob_fee: u128,
    pub max_blobs_per_tx: u64,
    pub blob_base_cost: u64,
}

impl BlobParams {
    pub const fn cancun() -> Self {
        Self {
            target_blob_count: 3,
            max_blob_count: 6,
            update_fraction: 3_338_477,
            min_blob_fee: 1,
            max_blobs_per_tx: 6,
            blob_base_cost: 0,
        }
    }
    pub const fn prague() -> Self {
        Self {
            target_blob_count: 6,
            max_blob_count: 9,
            update_fraction: 5_007_716,
            min_blob_fee: 1,
            max_blobs_per_tx: 9,
            blob_base_cost: 0,
        }
    }
    pub const fn osaka() -> Self {
        Self {
            target_blob_count: 6,
            max_blob_count: 9,
            update_fraction: 5_007_716,
            min_blob_fee: 1,
            max_blobs_per_tx: 6,
            blob_base_cost: 1 << 13,
        }
    }
}

pub enum Value {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

#[derive(Default)]
pub struct OtherFields {
    pub inner: BTreeMap<String, Value>,
}

#[derive(Default)]
pub struct EthashConfig {}

#[derive(Default)]
pub struct CliqueConfig {
    pub period: Option<u64>,
    pub epoch: Option<u64>,
}

#[derive(Default)]
pub struct ParliaConfig {
    pub period: Option<u64>,
    pub epoch: Option<u64>,
}

pub struct ChainConfig {
    pub chain_id: u64,
    pub homestead_block: Option<u64>,
    pub dao_fork_block: Option<u64>,
    pub dao_fork_support: bool,
    pub eip150_block: Option<u64>,
    pub eip155_block: Option<u64>,
    pub eip158_block: Option<u64>,
    pub byzantium_block: Option<u64>,
    pub constantinople_block: Option<u64>,
    pub petersburg_block: Option<u64>,
    pub istanbul_block: Option<u64>,
    pub muir_glacier_block: Option<u64>,
    pub berlin_block: Option<u64>,
    pub london_block: Option<u64>,
    pub arrow_glacier_block: Option<u64>,
    pub gray_glacier_block: Option<u64>,
    pub merge_netsplit_block: Option<u64>,
    pub shanghai_time: Option<u64>,
    pub cancun_time: Option<u64>,
    pub prague_time: Option<u64>,
    pub osaka_time: Option<u64>,
    pub bpo1_time: Option<u64>,
    pub bpo2_time: Option<u64>,
    pub bpo3_time: Option<u64>,
    pub bpo4_time: Option<u64>,
    pub bpo5_time: Option<u64>,
    pub time_x: Option<u64>,
    pub time_y: Option<u64>,
    pub terminal_total_difficulty: Option<U256>,
    pub terminal_total_difficulty_passed: bool,
    pub ethash: Option<EthashConfig>,
    pub clique: Option<CliqueConfig>,
    pub parlia: Option<ParliaConfig>,
    pub extra_fields: OtherFields,
    pub deposit_contract_address: Option<Address>,
    pub blob_schedule: BTreeMap<String, BlobParams>,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            chain_id: 1,
            homestead_block: None,
            dao_fork_block: None,
            dao_fork_support: false,
            eip150_block: None,
            eip155_block: None,
            eip158_block: None,
            byzantium_block: None,
            constantinople_block: None,
            petersburg_block: None,
            istanbul_block: None,
            muir_glacier_block: None,
            berlin_block: None,
            london_block: None,
            arrow_glacier_block: None,
            gray_glacier_block: None,
            merge_netsplit_block: None,
            shanghai_time: None,
            cancun_time: None,
            prague_time: None,
            osaka_time: None,
            bpo1_time: None,
            bpo2_time: None,
            bpo3_time: None,
            bpo4_time: None,
            bpo5_time: None,
            time_x: None,
            time_y: None,
            terminal_total_difficulty: None,
            terminal_total_difficulty_passed: false,
            ethash: None,
            clique: None,
            parlia: None,
            extra_fields: Default::default(),
            deposit_contract_address: None,
            blob_schedule: Default::default(),
        }
    }
}

pub struct GenesisAccount {
    pub nonce: Option<u64>,
    pub balance: U256,
    pub code: Option<Bytes>,
    pub storage: Option<BTreeMap<B256, B256>>,
    pub private_key: Option<B256>,
}

#[derive(Default)]
pub struct Genesis {
    pub config: ChainConfig,
    pub nonce: u64,
    pub timestamp: u64,
    pub extra_data: Bytes,
    pub gas_limit: u64,
    pub difficulty: U256,
    pub mix_hash: B256,
    pub coinbase: Address,
    pub alloc: BTreeMap<Address, GenesisAccount>,
    pub base_fee_per_gas: Option<u128>,
    pub excess_blob_gas: Option<u64>,
    pub blob_gas_used: Option<u64>,
    pub number: Option<u64>,
    pub parent_hash: Option<B256>,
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
    Dao,
    Tangerine,
    SpuriousDragon,
    Byzantium,
    Constantinople,
    Petersburg,
    Istanbul,
    MuirGlacier,
    Berlin,
    London,
    ArrowGlacier,
    GrayGlacier,
    Paris,
    Shanghai,
    Cancun,
    Prague,
}

impl EthereumHardfork {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Frontier => "Frontier",
            Self::Homestead => "Homestead",
            Self::Dao => "Dao",
            Self::Tangerine => "Tangerine",
            Self::SpuriousDragon => "SpuriousDragon",
            Self::Byzantium => "Byzantium",
            Self::Constantinople => "Constantinople",
            Self::Petersburg => "Petersburg",
            Self::Istanbul => "Istanbul",
            Self::MuirGlacier => "MuirGlacier",
            Self::Berlin => "Berlin",
            Self::London => "London",
            Self::ArrowGlacier => "ArrowGlacier",
            Self::GrayGlacier => "GrayGlacier",
            Self::Paris => "Paris",
            Self::Shanghai => "Shanghai",
            Self::Cancun => "Cancun",
            Self::Prague => "Prague",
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
    #[inline]
    pub fn get<H: Hardfork>(&self, fork: H) -> Option<ForkCondition> {
        self.map.get(fork.name()).copied()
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

impl Chain {
    #[inline]
    pub fn from_id(id: u64) -> Self {
        match unsafe { super::named_chain_from_id(id) } {
            Some(named) => Chain(ChainKind::Named(named)),
            None => Chain(ChainKind::Id(id)),
        }
    }
}

impl ChainHardforks {
    /// Replaces the condition of a known fork or appends a new one.
    #[inline(never)]
    pub fn insert<H: Hardfork + Clone>(&mut self, fork: H, condition: ForkCondition) {
        let name = fork.name();
        match self.map.insert(name, condition) {
            Some(_) => {
                if let Some(slot) = self.forks.iter_mut().find(|(f, _)| f.name() == name) {
                    slot.1 = condition;
                }
            }
            None => self.forks.push((Box::new(fork), condition)),
        }
    }
}

impl ChainSpecBuilder {
    pub fn chain(mut self, chain: Chain) -> Self {
        self.chain = Some(chain);
        self
    }

    pub fn genesis(mut self, genesis: Genesis) -> Self {
        self.genesis = Some(genesis);
        self
    }

    /// Activates every fork up to Shanghai (0x5bcc8d0 in node 115; body not modelled here).
    #[inline(never)]
    pub fn shanghai_activated(self) -> Self {
        unsafe { super::shanghai_activated(self) }
    }

    /// ChainSpecBuilder::build (0x5bccf90 in node 115; modelled in RE-002-i11388-chainspec-builder).
    #[inline(never)]
    pub fn build(self) -> ChainSpec {
        unsafe { super::build(self) }
    }
}
