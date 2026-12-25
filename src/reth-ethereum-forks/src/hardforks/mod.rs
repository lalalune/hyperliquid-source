//! Hardfork definitions, activation conditions, and sorted `ChainHardforks` schedule
//! matching node #115 `z_forks/reth-ethereum-forks/src/hardforks/mod.rs` (`0x5bd51a0`).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

/// Hardfork set string observed in `#115` `.rodata` at `0x45a5af` (paired with `reth-chainspec`).
pub const HARDFORK_SET_LABEL_NODE115: &str = "ParisCancunPragueOsakaAmsterdam";

/// Little-endian 256-bit unsigned integer used for `ForkCondition::TTD`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);

    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    pub const fn from_limbs(limbs: [u64; 4]) -> Self {
        Self(limbs)
    }
}

impl Ord for U256 {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Activation condition for a hardfork.
///
/// Size verified as 56 bytes against `#115` `0x5bd51a0` (`RE-002-i3929-zforks-byte-matches-wave6`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ForkCondition {
    /// Activated at a specific block number (`block >= activation`).
    Block(u64),
    /// Activated when terminal total difficulty is reached.
    TTD {
        activation_block_number: u64,
        fork_block: Option<u64>,
        total_difficulty: U256,
    },
    /// Activated at a specific UNIX timestamp (`timestamp >= activation`).
    Timestamp(u64),
    /// Never activated.
    #[default]
    Never,
}

const _: () = assert!(std::mem::size_of::<ForkCondition>() == 56);

impl ForkCondition {
    /// Whether this condition is active at the given block number.
    #[inline]
    pub const fn active_at_block(&self, current_block: u64) -> bool {
        match *self {
            Self::Block(block) => current_block >= block,
            // `activation_block_number` is the first post-merge block; `fork_block`
            // is only the EIP-2124 `FORK_NEXT` advertisement block (e.g. Sepolia's
            // post-merge upgrade weeks after Paris activated), so it must not
            // delay activation. #115 0x47357f3 compares the block with +0x10
            // (activation_block_number) for both TTD tags.
            Self::TTD {
                activation_block_number,
                ..
            } => current_block >= activation_block_number,
            Self::Timestamp(_) | Self::Never => false,
        }
    }

    /// Whether this condition is active at the given timestamp (`setae` predicate in `#115` `0x5bcd9f0`).
    #[inline]
    pub const fn active_at_timestamp(&self, timestamp: u64) -> bool {
        match *self {
            Self::Timestamp(ts) => timestamp >= ts,
            Self::Block(_) | Self::TTD { .. } | Self::Never => false,
        }
    }

    /// Returns the activation timestamp if this is `ForkCondition::Timestamp`.
    #[inline]
    pub const fn as_timestamp(&self) -> Option<u64> {
        match *self {
            Self::Timestamp(ts) => Some(ts),
            _ => None,
        }
    }

    /// Returns `(activation_block_number, total_difficulty)` if this is `ForkCondition::TTD`.
    #[inline]
    pub const fn as_ttd(&self) -> Option<(u64, U256)> {
        match *self {
            Self::TTD {
                activation_block_number,
                total_difficulty,
                ..
            } => Some((activation_block_number, total_difficulty)),
            _ => None,
        }
    }
}

/// Trait implemented by named hardforks stored in [`ChainHardforks`].
pub trait Hardfork: Send + Sync + fmt::Debug {
    fn name(&self) -> &'static str;
}

/// Ethereum hardfork variants observed in `#115` (`0x5bd51a0`, `0x5bccf90`, `0x5bcd9f0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum EthereumHardfork {
    Frontier = 0,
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
    Bpo1,
    Bpo2,
    Bpo3,
    Bpo4,
    Bpo5,
    Amsterdam,
}

impl Hardfork for EthereumHardfork {
    fn name(&self) -> &'static str {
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
            Self::Bpo1 => "Bpo1",
            Self::Bpo2 => "Bpo2",
            Self::Bpo3 => "Bpo3",
            Self::Bpo4 => "Bpo4",
            Self::Bpo5 => "Bpo5",
            Self::Amsterdam => "Amsterdam",
        }
    }
}

/// Trait for querying Ethereum hardfork activation conditions.
pub trait EthereumHardforks {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition;

    fn is_shanghai_active_at_timestamp(&self, timestamp: u64) -> bool {
        self.ethereum_fork_activation(EthereumHardfork::Shanghai)
            .active_at_timestamp(timestamp)
    }

    fn is_cancun_active_at_timestamp(&self, timestamp: u64) -> bool {
        self.ethereum_fork_activation(EthereumHardfork::Cancun)
            .active_at_timestamp(timestamp)
    }

    fn is_prague_active_at_timestamp(&self, timestamp: u64) -> bool {
        self.ethereum_fork_activation(EthereumHardfork::Prague)
            .active_at_timestamp(timestamp)
    }

    fn is_osaka_active_at_timestamp(&self, timestamp: u64) -> bool {
        self.ethereum_fork_activation(EthereumHardfork::Osaka)
            .active_at_timestamp(timestamp)
    }

    fn is_amsterdam_active_at_timestamp(&self, timestamp: u64) -> bool {
        self.ethereum_fork_activation(EthereumHardfork::Amsterdam)
            .active_at_timestamp(timestamp)
    }
}

/// Ordered collection of `(Hardfork, ForkCondition)` entries.
///
/// Mirrors `#115` `z_forks/reth-ethereum-forks/src/hardforks/mod.rs:150:20` (`0x5bd51a0`):
/// entries are deduplicated by `Hardfork::name()` and maintained in sorted order by
/// condition. Equal conditions retain insertion order.
#[derive(Debug, Default)]
pub struct ChainHardforks {
    forks: Vec<(Box<dyn Hardfork>, ForkCondition)>,
    by_name: BTreeMap<&'static str, ForkCondition>,
}

impl ChainHardforks {
    pub fn new(forks: Vec<(Box<dyn Hardfork>, ForkCondition)>) -> Self {
        let mut out = Self::default();
        for (fork, condition) in forks {
            out.insert_boxed(fork, condition);
        }
        out
    }

    /// Inserts or replaces a hardfork condition, keeping `self.forks` sorted by condition
    /// with replacements placed after existing ties.
    pub fn insert<H: Hardfork + 'static>(&mut self, fork: H, condition: ForkCondition) {
        self.insert_boxed(Box::new(fork), condition);
    }

    /// Boxed variant of [`Self::insert`].
    pub fn insert_boxed(&mut self, fork: Box<dyn Hardfork>, condition: ForkCondition) {
        let name = fork.name();
        self.forks.retain(|(existing, _)| existing.name() != name);
        self.by_name.remove(name);
        // The unsigned JA exits at 0x5bd5270 and 0x5bd53a8 skip equal
        // blocks and timestamps. Names identify replacements only.
        let idx = self
            .forks
            .iter()
            .position(|(_, existing)| *existing > condition)
            .unwrap_or(self.forks.len());
        self.by_name.insert(name, condition);
        self.forks.insert(idx, (fork, condition));
    }

    /// Looks up a hardfork by name (`memcmp` + length tie-break in `#115` `0x5bcd9f0`).
    pub fn get<H: Hardfork>(&self, fork: H) -> Option<ForkCondition> {
        self.get_by_name(fork.name())
    }

    /// Looks up a hardfork condition by exact fork name string.
    pub fn get_by_name(&self, name: &str) -> Option<ForkCondition> {
        self.by_name.get(name).copied()
    }

    /// Returns `ForkCondition::Never` when absent.
    pub fn fork<H: Hardfork>(&self, fork: H) -> ForkCondition {
        self.get(fork).unwrap_or(ForkCondition::Never)
    }

    pub fn is_empty(&self) -> bool {
        self.forks.is_empty()
    }

    pub fn len(&self) -> usize {
        self.forks.len()
    }

    pub fn forks_iter(&self) -> impl Iterator<Item = (&dyn Hardfork, ForkCondition)> {
        self.forks.iter().map(|(f, c)| (f.as_ref(), *c))
    }
}

impl EthereumHardforks for ChainHardforks {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.fork(fork)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_condition_size_and_order() {
        assert_eq!(std::mem::size_of::<ForkCondition>(), 56);
        assert!(ForkCondition::Block(0) < ForkCondition::Timestamp(0));
        assert!(ForkCondition::Timestamp(u64::MAX) < ForkCondition::Never);
        let ttd_a = ForkCondition::TTD {
            activation_block_number: 1,
            fork_block: None,
            total_difficulty: U256::from_u64(10),
        };
        let ttd_b = ForkCondition::TTD {
            activation_block_number: 1,
            fork_block: None,
            total_difficulty: U256::from_u64(20),
        };
        assert!(ttd_a < ttd_b);
        assert!(ForkCondition::Block(100) < ttd_a);
        assert!(ttd_b < ForkCondition::Timestamp(0));
    }

    #[test]
    fn insert_deduplicates_and_maintains_sorted_order() {
        let mut forks = ChainHardforks::default();
        forks.insert(EthereumHardfork::Amsterdam, ForkCondition::Timestamp(2000));
        forks.insert(EthereumHardfork::Shanghai, ForkCondition::Timestamp(1000));
        forks.insert(EthereumHardfork::Prague, ForkCondition::Timestamp(1500));
        forks.insert(
            EthereumHardfork::Paris,
            ForkCondition::TTD {
                activation_block_number: 0,
                fork_block: Some(0),
                total_difficulty: U256::ZERO,
            },
        );
        // Replace Shanghai with an earlier timestamp.
        forks.insert(EthereumHardfork::Shanghai, ForkCondition::Timestamp(500));

        assert_eq!(forks.len(), 4);
        let names: Vec<&str> = forks.forks_iter().map(|(f, _)| f.name()).collect();
        assert_eq!(names, vec!["Paris", "Shanghai", "Prague", "Amsterdam"]);
        assert_eq!(
            forks.get(EthereumHardfork::Shanghai),
            Some(ForkCondition::Timestamp(500))
        );
        assert!(!forks.is_shanghai_active_at_timestamp(499));
        assert!(forks.is_shanghai_active_at_timestamp(500));
        assert!(forks.is_amsterdam_active_at_timestamp(2000));
        assert!(!forks.is_amsterdam_active_at_timestamp(1999));
        assert_eq!(forks.fork(EthereumHardfork::Cancun), ForkCondition::Never);
    }

    #[test]
    fn equal_conditions_append_and_replacement_reindexes() {
        use EthereumHardfork::{Cancun, Dao, Frontier, Shanghai};
        use ForkCondition::{Block, Never, Timestamp, TTD};

        for condition in [
            Block(0),
            Block(u64::MAX),
            TTD {
                activation_block_number: 0,
                fork_block: None,
                total_difficulty: U256::ZERO,
            },
            TTD {
                activation_block_number: 1,
                fork_block: Some(0),
                total_difficulty: U256::from_u64(42),
            },
            Timestamp(0),
            Timestamp(u64::MAX),
            Never,
        ] {
            let mut forks = ChainHardforks::new(vec![
                (Box::new(Frontier), condition),
                (Box::new(Dao), condition),
            ]);
            let names = |f: &ChainHardforks| {
                f.forks_iter().map(|(k, _)| k.name()).collect::<Vec<_>>()
            };
            assert_eq!(names(&forks), ["Frontier", "Dao"]);
            forks.insert(Frontier, condition);
            assert_eq!(names(&forks), ["Dao", "Frontier"]);
            forks.insert(Dao, Timestamp(1));
            assert_eq!(forks.get(Dao), Some(Timestamp(1)));
            assert_eq!(forks.get(Frontier), Some(condition));
            assert_eq!(forks.len(), 2);
        }

        let mut forks = ChainHardforks::default();
        forks.insert(Shanghai, Timestamp(0));
        forks.insert(Cancun, Timestamp(0));
        assert_eq!(forks.forks_iter().next().unwrap().0.name(), "Shanghai");
        forks.insert(Shanghai, Timestamp(1));
        assert!(!forks.is_shanghai_active_at_timestamp(0));
        assert!(forks.is_cancun_active_at_timestamp(0));
    }

    #[test]
    fn ttd_active_at_block_uses_activation_not_fork_block() {
        // Sepolia-style schedule: Paris activates at the first post-merge block,
        // while `fork_block` is the later EIP-2124 FORK_NEXT block (1735371).
        let paris = ForkCondition::TTD {
            activation_block_number: 1_450_409,
            fork_block: Some(1_735_371),
            total_difficulty: U256::from_u64(17_000_000_000_000_000),
        };
        assert!(!paris.active_at_block(1_450_408));
        assert!(paris.active_at_block(1_450_409));
        assert!(paris.active_at_block(1_600_000));
        assert!(paris.active_at_block(1_735_371));
    }

    #[test]
    fn u256_high_limb_ordering() {
        let low = U256::from_limbs([u64::MAX, 0, 0, 0]);
        let high = U256::from_limbs([0, 1, 0, 0]);
        assert!(low < high);
        assert_eq!(high.cmp(&high), Ordering::Equal);
    }
}
