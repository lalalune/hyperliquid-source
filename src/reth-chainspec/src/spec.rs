//! `ChainSpec`, `ChainSpecBuilder::build` (`0x5bccf90`), and `make_genesis_header`
//! (`0x5bcd9f0`) matching Hyperliquid node #115 `z_forks/reth-chainspec/src/spec.rs`.

use reth_ethereum_forks::{
    ChainHardforks, EthereumHardfork, EthereumHardforks, ForkCondition, U256,
};

/// `keccak256(RLP(""))` — Shanghai empty `withdrawals_root` verified in `#115` `0x5bce3d9`.
pub const EMPTY_ROOT_HASH: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8,
    0x6e, 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63,
    0xb4, 0x21,
];

/// `sha256("")` — Prague empty `requests_hash` verified in `#115` `0x5bce42a`.
pub const EMPTY_REQUESTS_HASH: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
    0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
    0xb8, 0x55,
];

/// `keccak256(RLP([]))` — `.rodata` `0x457d80`, reused for `ommers_hash` and Amsterdam
/// `block_access_list_hash` verified in `#115` `0x5bce451`.
pub const EMPTY_OMMER_ROOT_HASH: [u8; 32] = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4,
    0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4,
    0x93, 0x47,
];

/// Genesis configuration inputs consumed by [`ChainSpecBuilder::build`] and [`make_genesis_header`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Genesis {
    pub nonce: u64,
    pub timestamp: u64,
    pub extra_data: Vec<u8>,
    pub gas_limit: u64,
    pub difficulty: U256,
    pub mix_hash: [u8; 32],
    pub coinbase: [u8; 20],
    /// The header retains the low word of this value when London is active.
    pub base_fee_per_gas: Option<u128>,
    pub excess_blob_gas: Option<u64>,
    pub blob_gas_used: Option<u64>,
    pub state_root: [u8; 32],
}

/// Genesis block header fields produced by [`make_genesis_header`] (`0x5bcd9f0`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenesisHeader {
    pub ommers_hash: [u8; 32],
    pub beneficiary: [u8; 20],
    pub state_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub difficulty: U256,
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Vec<u8>,
    pub mix_hash: [u8; 32],
    pub nonce: u64,
    pub base_fee_per_gas: Option<u64>,
    pub withdrawals_root: Option<[u8; 32]>,
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub parent_beacon_block_root: Option<[u8; 32]>,
    pub requests_hash: Option<[u8; 32]>,
    pub block_access_list_hash: Option<[u8; 32]>,
    pub slot_number: Option<u64>,
}

/// Header paired with an optional cached block hash (`SealedHeader::new_unhashed`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealedHeader {
    pub header: GenesisHeader,
    pub hash: Option<[u8; 32]>,
}

impl SealedHeader {
    pub fn new_unhashed(header: GenesisHeader) -> Self {
        Self { header, hash: None }
    }
}

/// Constructs the genesis header using the exact `#115` `0x5bcd9f0` (`RE-002-node115-i11388-b`)
/// timestamp activation predicates:
/// - Shanghai active at `genesis.timestamp` -> `withdrawals_root = Some(EMPTY_ROOT_HASH)`
/// - Cancun active at `genesis.timestamp` -> `parent_beacon_block_root = Some([0; 32])`,
///   `blob_gas_used = Some(genesis.blob_gas_used.unwrap_or(0))`,
///   `excess_blob_gas = Some(genesis.excess_blob_gas.unwrap_or(0))`
/// - Prague active at `genesis.timestamp` -> `requests_hash = Some(EMPTY_REQUESTS_HASH)`
/// - Amsterdam active at `genesis.timestamp` ->
///   `block_access_list_hash = Some(EMPTY_OMMER_ROOT_HASH)` and `slot_number = Some(0)`
pub fn make_genesis_header(genesis: &Genesis, hardforks: &ChainHardforks) -> GenesisHeader {
    // #115 0x5bcdaeb..0x5bcdb72, 0x5bcdc5c..0x5bcdc76.
    // Unlike active_at_block, this lookup ignores the optional TTD fork_block.
    let london = matches!(
        hardforks.get(EthereumHardfork::London),
        Some(ForkCondition::Block(0) | ForkCondition::TTD { activation_block_number: 0, .. })
    );
    let shanghai = hardforks.is_shanghai_active_at_timestamp(genesis.timestamp);
    let cancun = hardforks.is_cancun_active_at_timestamp(genesis.timestamp);
    let prague = hardforks.is_prague_active_at_timestamp(genesis.timestamp);
    let amsterdam = hardforks.is_amsterdam_active_at_timestamp(genesis.timestamp);

    GenesisHeader {
        ommers_hash: EMPTY_OMMER_ROOT_HASH,
        beneficiary: genesis.coinbase,
        state_root: genesis.state_root,
        transactions_root: EMPTY_ROOT_HASH,
        receipts_root: EMPTY_ROOT_HASH,
        difficulty: genesis.difficulty,
        number: 0,
        gas_limit: genesis.gas_limit,
        gas_used: 0,
        timestamp: genesis.timestamp,
        extra_data: genesis.extra_data.clone(),
        mix_hash: genesis.mix_hash,
        nonce: genesis.nonce,
        base_fee_per_gas: london.then(|| genesis.base_fee_per_gas.unwrap_or(1_000_000_000) as u64),
        withdrawals_root: shanghai.then_some(EMPTY_ROOT_HASH),
        blob_gas_used: cancun.then_some(genesis.blob_gas_used.unwrap_or(0)),
        excess_blob_gas: cancun.then_some(genesis.excess_blob_gas.unwrap_or(0)),
        parent_beacon_block_root: cancun.then_some([0u8; 32]),
        requests_hash: prague.then_some(EMPTY_REQUESTS_HASH),
        block_access_list_hash: amsterdam.then_some(EMPTY_OMMER_ROOT_HASH),
        slot_number: amsterdam.then_some(0),
    }
}

/// Chain specification assembled by [`ChainSpecBuilder::build`] (`0x5bccf90`).
#[derive(Debug, Default)]
pub struct ChainSpec {
    pub chain: u64,
    pub genesis_header: SealedHeader,
    pub genesis: Genesis,
    pub hardforks: ChainHardforks,
    pub paris_block_and_final_difficulty: Option<(u64, U256)>,
    pub deposit_contract: Option<[u8; 20]>,
}

/// Builder for [`ChainSpec`] matching `#115` `0x5bccf90..0x5bcd9e5` (`src/spec.rs:1220:36` & `1222:31`).
#[derive(Debug, Default)]
pub struct ChainSpecBuilder {
    chain: Option<u64>,
    genesis: Option<Genesis>,
    hardforks: ChainHardforks,
}

impl ChainSpecBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn chain(mut self, chain: u64) -> Self {
        self.chain = Some(chain);
        self
    }

    pub fn genesis(mut self, genesis: Genesis) -> Self {
        self.genesis = Some(genesis);
        self
    }

    pub fn with_fork(mut self, fork: EthereumHardfork, condition: ForkCondition) -> Self {
        self.hardforks.insert(fork, condition);
        self
    }

    pub fn hardforks(mut self, hardforks: ChainHardforks) -> Self {
        self.hardforks = hardforks;
        self
    }

    /// Builds the [`ChainSpec`].
    ///
    /// Matches `#115` `0x5bccf90`:
    /// 1. Extracts `paris_block_and_final_difficulty` from `EthereumHardfork::Paris` if `TTD`.
    /// 2. Checks `genesis` first (`"The genesis is required"`).
    /// 3. Checks `chain` second (`"The chain is required"`).
    /// 4. Computes `genesis_header` via [`make_genesis_header`].
    pub fn build(self) -> ChainSpec {
        let paris_block_and_final_difficulty = self
            .hardforks
            .get(EthereumHardfork::Paris)
            .and_then(|cond| cond.as_ttd());
        let genesis = self.genesis.expect("The genesis is required");
        let chain = self.chain.expect("The chain is required");
        let genesis_header = SealedHeader::new_unhashed(make_genesis_header(&genesis, &self.hardforks));
        ChainSpec {
            chain,
            genesis_header,
            genesis,
            hardforks: self.hardforks,
            paris_block_and_final_difficulty,
            deposit_contract: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "The genesis is required")]
    fn build_checks_genesis_before_chain() {
        let _ = ChainSpecBuilder::new().build();
    }

    #[test]
    #[should_panic(expected = "The chain is required")]
    fn build_checks_chain_after_genesis() {
        let _ = ChainSpecBuilder::new().genesis(Genesis::default()).build();
    }

    #[test]
    fn build_extracts_paris_ttd_and_amsterdam_genesis_fields() {
        let genesis = Genesis {
            timestamp: 1000,
            gas_limit: 30_000_000,
            ..Default::default()
        };
        let spec = ChainSpecBuilder::new()
            .chain(999)
            .genesis(genesis)
            .with_fork(
                EthereumHardfork::Paris,
                ForkCondition::TTD {
                    activation_block_number: 0,
                    fork_block: Some(0),
                    total_difficulty: U256::from_u64(42),
                },
            )
            .with_fork(EthereumHardfork::Shanghai, ForkCondition::Timestamp(1000))
            .with_fork(EthereumHardfork::Prague, ForkCondition::Timestamp(1000))
            .with_fork(EthereumHardfork::Amsterdam, ForkCondition::Timestamp(1000))
            .build();

        assert_eq!(spec.chain, 999);
        assert_eq!(
            spec.paris_block_and_final_difficulty,
            Some((0, U256::from_u64(42)))
        );
        let h = &spec.genesis_header.header;
        assert_eq!(h.withdrawals_root, Some(EMPTY_ROOT_HASH));
        assert_eq!(h.requests_hash, Some(EMPTY_REQUESTS_HASH));
        assert_eq!(h.block_access_list_hash, Some(EMPTY_OMMER_ROOT_HASH));
        assert_eq!(h.slot_number, Some(0));
        assert_eq!(h.ommers_hash, EMPTY_OMMER_ROOT_HASH);
    }

    #[test]
    fn london_genesis_fee_uses_activation_block_and_low_word() {
        let fee = |condition, base_fee_per_gas| {
            ChainSpecBuilder::new()
                .chain(999)
                .genesis(Genesis { base_fee_per_gas, ..Genesis::default() })
                .with_fork(EthereumHardfork::London, condition)
                .build()
                .genesis_header.header.base_fee_per_gas
        };
        let ttd = |activation_block_number, fork_block| ForkCondition::TTD {
            activation_block_number,
            fork_block: Some(fork_block),
            total_difficulty: U256::from_u64(42),
        };
        assert_eq!(fee(ForkCondition::Block(0), None), Some(1_000_000_000));
        assert_eq!(fee(ForkCondition::Block(0), Some(0)), Some(0));
        assert_eq!(fee(ForkCondition::Block(1), Some(17)), None);
        assert_eq!(fee(ttd(0, 1), Some((1 << 64) + 17)), Some(17));
        assert_eq!(fee(ttd(1, 0), Some(17)), None);
    }

    #[test]
    fn make_genesis_header_respects_timestamp_boundary_and_absence() {
        let genesis = Genesis {
            timestamp: 999,
            ..Default::default()
        };
        let mut forks = ChainHardforks::default();
        forks.insert(EthereumHardfork::Shanghai, ForkCondition::Timestamp(1000));
        forks.insert(EthereumHardfork::Prague, ForkCondition::Timestamp(1000));
        forks.insert(EthereumHardfork::Amsterdam, ForkCondition::Timestamp(1000));

        let h = make_genesis_header(&genesis, &forks);
        assert!(h.withdrawals_root.is_none());
        assert!(h.requests_hash.is_none());
        assert!(h.block_access_list_hash.is_none());
        assert!(h.slot_number.is_none());

        // Empty schedule clears all four optional fields (matching 0x5bcdc76..0x5bcdcac).
        let empty = make_genesis_header(&Genesis { timestamp: u64::MAX, ..Default::default() }, &ChainHardforks::default());
        assert!(empty.withdrawals_root.is_none());
        assert!(empty.requests_hash.is_none());
        assert!(empty.block_access_list_hash.is_none());
        assert!(empty.slot_number.is_none());
    }
}
