//! Data types of the node #115 chain spec, reduced from the layout model in
//! RE-011-node115-evm-hyper-chain-spec (itself from RE-002-i11388-chainspec-builder). MIT.
//! Names are inferences: most follow reth and alloy, and the node does not show field names.
use bytes::Bytes;
use once_cell::sync::OnceCell;
use std::collections::BTreeMap;

pub type B256 = [u8; 32];
pub type B64 = [u8; 8];
pub type Address = [u8; 20];
pub type Bloom = [u8; 256];

pub struct U256 {
    pub limbs: [u64; 4],
}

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

pub struct SealedHeader {
    pub hash: OnceCell<B256>,
    pub header: Header,
}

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

pub struct GenesisAccount {
    pub nonce: Option<u64>,
    pub balance: U256,
    pub code: Option<Bytes>,
    pub storage: Option<BTreeMap<B256, B256>>,
    pub private_key: Option<B256>,
}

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

pub struct Chain(pub ChainKind);

pub enum ForkCondition {
    Block(u64),
    TTD { activation_block_number: u64, fork_block: Option<u64>, total_difficulty: U256 },
    Timestamp(u64),
    Never,
}

pub trait Hardfork: Send + Sync + 'static {
    fn name(&self) -> &'static str;
}

pub struct ChainHardforks {
    pub forks: Vec<(Box<dyn Hardfork>, ForkCondition)>,
    pub map: BTreeMap<&'static str, ForkCondition>,
}

pub struct BaseFeeParams {
    pub max_change_denominator: u128,
    pub elasticity_multiplier: u128,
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

pub struct DepositContract {
    pub address: Address,
    pub block: u64,
    pub topic: B256,
}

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
