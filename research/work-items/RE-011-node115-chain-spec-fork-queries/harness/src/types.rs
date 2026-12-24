//! Data types of the node #115 chain spec, reduced from the layout model in
//! RE-011-node115-evm-hyper-chain-spec (itself from RE-002-i11388-chainspec-builder). MIT.
//! Names are inferences: most follow reth and alloy, and the node does not show field names.
use bytes::Bytes;
use fee::{calc_next_block_base_fee, BaseFeeParams};
use once_cell::sync::OnceCell;
use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

pub type B256 = [u8; 32];
pub type B64 = [u8; 8];
pub type Address = [u8; 20];

pub struct Bloom(pub [u8; 256]);
impl Default for Bloom {
    fn default() -> Self {
        Self([0; 256])
    }
}

#[derive(Clone, Copy, Default)]
pub struct U256 {
    pub limbs: [u64; 4],
}

#[derive(Default)]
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

#[derive(Default)]
pub struct SealedHeader {
    pub hash: OnceCell<B256>,
    pub header: Header,
}

#[derive(Default)]
pub struct BlobParams {
    pub target_blob_count: u64,
    pub max_blob_count: u64,
    pub update_fraction: u128,
    pub min_blob_fee: u128,
    pub max_blobs_per_tx: u64,
    pub blob_base_cost: u64,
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

pub struct EthashConfig {}

pub struct CliqueConfig {
    pub period: Option<u64>,
    pub epoch: Option<u64>,
}

pub struct ParliaConfig {
    pub period: Option<u64>,
    pub epoch: Option<u64>,
}

#[derive(Default)]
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

#[derive(Default)]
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
pub enum NamedChain {
    Mainnet = 1,
    Sepolia = 11_155_111,
    Hyperliquid = 999,
}

pub enum ChainKind {
    Named(NamedChain),
    Id(u64),
}

#[derive(Default)]
pub struct Chain(pub ChainKind);
impl Default for ChainKind {
    fn default() -> Self {
        Self::Id(0)
    }
}

#[derive(Clone, Copy)]
pub enum ForkCondition {
    Block(u64),
    TTD { activation_block_number: u64, fork_block: Option<u64>, total_difficulty: U256 },
    Timestamp(u64),
    Never,
}

impl ForkCondition {
    pub const fn active_at_block(&self, current_block: u64) -> bool {
        matches!(self, Self::Block(block) | Self::TTD { activation_block_number: block, .. }
            if current_block >= *block)
    }
    pub const fn active_at_timestamp(&self, timestamp: u64) -> bool {
        matches!(self, Self::Timestamp(time) if timestamp >= *time)
    }
}

pub struct Private;

/// Object-safe clone. The method returns the new box as a thin pointer.
pub trait DynClone {
    fn clone_box(&self, _: Private) -> *mut ();
}
impl<T: Clone> DynClone for T {
    fn clone_box(&self, _: Private) -> *mut () {
        Box::into_raw(Box::new(self.clone())) as *mut ()
    }
}

pub trait Hardfork: Any + DynClone + Send + Sync + 'static {
    fn name(&self) -> &'static str;
}
impl Clone for Box<dyn Hardfork> {
    fn clone(&self) -> Self {
        let mut fat: *const dyn Hardfork = &**self;
        // SAFETY: `clone_box` returns a box of the same concrete type, so the vtable still fits.
        unsafe {
            let data = &mut fat as *mut *const dyn Hardfork as *mut *mut ();
            *data = (**self).clone_box(Private);
            Box::from_raw(fat as *mut dyn Hardfork)
        }
    }
}
impl Hardfork for Box<dyn Hardfork> {
    fn name(&self) -> &'static str {
        (**self).name()
    }
}

#[derive(Default)]
pub struct ChainHardforks {
    pub forks: Vec<(Box<dyn Hardfork>, ForkCondition)>,
    pub map: BTreeMap<&'static str, ForkCondition>,
}

pub struct ForkBaseFeeParams(pub Vec<(Box<dyn Hardfork>, BaseFeeParams)>);

pub enum BaseFeeParamsKind {
    Constant(BaseFeeParams),
    Variable(ForkBaseFeeParams),
}
impl Default for BaseFeeParamsKind {
    fn default() -> Self {
        Self::Constant(BaseFeeParams::ethereum())
    }
}

#[derive(Default)]
pub struct BlobScheduleBlobParams {
    pub cancun: BlobParams,
    pub prague: BlobParams,
    pub osaka: BlobParams,
    pub scheduled: Vec<(u64, BlobParams)>,
}

pub struct DepositContract {
    pub address: Address,
    pub block: u64,
    pub topic: B256,
}

#[derive(Default)]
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

impl ChainHardforks {
    pub fn get<H: Hardfork>(&self, fork: H) -> Option<ForkCondition> {
        self.map.get(fork.name()).copied()
    }
    pub fn fork<H: Hardfork>(&self, fork: H) -> ForkCondition {
        self.get(fork).unwrap_or(ForkCondition::Never)
    }
    pub fn is_fork_active_at_timestamp<H: Hardfork>(&self, fork: H, timestamp: u64) -> bool {
        self.fork(fork).active_at_timestamp(timestamp)
    }
}

#[derive(Clone, Copy)]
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
    Osaka,
    Amsterdam,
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
            Self::Osaka => "Osaka",
            Self::Amsterdam => "Amsterdam",
        }
    }
}
impl Hardfork for EthereumHardfork {
    fn name(&self) -> &'static str {
        Self::name(self)
    }
}

pub trait EthereumHardforks {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition;

    fn is_ethereum_fork_active_at_timestamp(&self, fork: EthereumHardfork, timestamp: u64) -> bool {
        self.ethereum_fork_activation(fork).active_at_timestamp(timestamp)
    }
    fn is_ethereum_fork_active_at_block(&self, fork: EthereumHardfork, block: u64) -> bool {
        self.ethereum_fork_activation(fork).active_at_block(block)
    }
    fn is_shanghai_active_at_timestamp(&self, timestamp: u64) -> bool {
        self.is_ethereum_fork_active_at_timestamp(EthereumHardfork::Shanghai, timestamp)
    }
    fn is_cancun_active_at_timestamp(&self, timestamp: u64) -> bool {
        self.is_ethereum_fork_active_at_timestamp(EthereumHardfork::Cancun, timestamp)
    }
    fn is_prague_active_at_timestamp(&self, timestamp: u64) -> bool {
        self.is_ethereum_fork_active_at_timestamp(EthereumHardfork::Prague, timestamp)
    }
    fn is_osaka_active_at_timestamp(&self, timestamp: u64) -> bool {
        self.is_ethereum_fork_active_at_timestamp(EthereumHardfork::Osaka, timestamp)
    }
    fn is_amsterdam_active_at_timestamp(&self, timestamp: u64) -> bool {
        self.is_ethereum_fork_active_at_timestamp(EthereumHardfork::Amsterdam, timestamp)
    }
    fn is_homestead_active_at_block(&self, block: u64) -> bool {
        self.is_ethereum_fork_active_at_block(EthereumHardfork::Homestead, block)
    }
    fn is_tangerine_active_at_block(&self, block: u64) -> bool {
        self.is_ethereum_fork_active_at_block(EthereumHardfork::Tangerine, block)
    }
    fn is_spurious_dragon_active_at_block(&self, block: u64) -> bool {
        self.is_ethereum_fork_active_at_block(EthereumHardfork::SpuriousDragon, block)
    }
    fn is_byzantium_active_at_block(&self, block: u64) -> bool {
        self.is_ethereum_fork_active_at_block(EthereumHardfork::Byzantium, block)
    }
    fn is_petersburg_active_at_block(&self, block: u64) -> bool {
        self.is_ethereum_fork_active_at_block(EthereumHardfork::Petersburg, block)
    }
    fn is_istanbul_active_at_block(&self, block: u64) -> bool {
        self.is_ethereum_fork_active_at_block(EthereumHardfork::Istanbul, block)
    }
    fn is_berlin_active_at_block(&self, block: u64) -> bool {
        self.is_ethereum_fork_active_at_block(EthereumHardfork::Berlin, block)
    }
    fn is_london_active_at_block(&self, block: u64) -> bool {
        self.is_ethereum_fork_active_at_block(EthereumHardfork::London, block)
    }
    fn is_paris_active_at_block(&self, block: u64) -> bool {
        self.is_ethereum_fork_active_at_block(EthereumHardfork::Paris, block)
    }
}
impl EthereumHardforks for ChainSpec {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.hardforks.fork(fork)
    }
}
impl<T: EthereumHardforks> EthereumHardforks for &T {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        (**self).ethereum_fork_activation(fork)
    }
}
impl<T: EthereumHardforks> EthereumHardforks for Arc<T> {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        (**self).ethereum_fork_activation(fork)
    }
}

pub trait BlockHeader {
    fn gas_used(&self) -> u64;
    fn gas_limit(&self) -> u64;
    fn base_fee_per_gas(&self) -> Option<u64>;
}
impl BlockHeader for Header {
    fn gas_used(&self) -> u64 {
        self.gas_used
    }
    fn gas_limit(&self) -> u64 {
        self.gas_limit
    }
    fn base_fee_per_gas(&self) -> Option<u64> {
        self.base_fee_per_gas
    }
}

pub trait EthChainSpec {
    type Header: BlockHeader;

    fn base_fee_params_at_timestamp(&self, timestamp: u64) -> BaseFeeParams;

    /// 0x41f9d50.
    #[inline(never)]
    fn next_block_base_fee(&self, parent: &Self::Header, target_timestamp: u64) -> Option<u64> {
        Some(calc_next_block_base_fee(
            parent.gas_used(),
            parent.gas_limit(),
            parent.base_fee_per_gas()?,
            self.base_fee_params_at_timestamp(target_timestamp),
        ))
    }
}
impl EthChainSpec for ChainSpec {
    type Header = Header;

    /// The last listed fork that is active selects the parameters; otherwise the first row does.
    fn base_fee_params_at_timestamp(&self, timestamp: u64) -> BaseFeeParams {
        match self.base_fee_params {
            BaseFeeParamsKind::Constant(params) => params,
            BaseFeeParamsKind::Variable(ForkBaseFeeParams(ref rows)) => {
                for (fork, params) in rows.iter().rev() {
                    if self.hardforks.is_fork_active_at_timestamp(fork.clone(), timestamp) {
                        return *params;
                    }
                }
                rows.first().map(|(_, params)| *params).unwrap_or(BaseFeeParams::ethereum())
            }
        }
    }
}
