//! Cross-crate core types for clean-room rustc 1.95.0 ThinLTO reconstruction
//! of z_forks/reth-ethereum-forks ChainHardforks::insert (0x5bd51a0..0x5bd5668, 1,224 B).
//! Zero external crates.io dependencies. MIT licensed.

#![crate_type = "rlib"]
use std::cmp::Ordering;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl Ord for U256 {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        let mut borrow = 0u8;
        let mut acc = 0u64;
        for i in 0..4 {
            let mut x = 0u64;
            borrow = core::arch::x86_64::_subborrow_u64(borrow, self.0[i], other.0[i], &mut x);
            acc |= x;
        }
        if acc == 0 {
            Ordering::Equal
        } else if borrow != 0 {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    }
}

impl PartialOrd for U256 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ForkCondition {
    Block(u64),
    TTD {
        activation_block_number: u64,
        fork_block: Option<u64>,
        total_difficulty: U256,
    },
    Timestamp(u64),
    Never,
}

const _: () = assert!(std::mem::size_of::<ForkCondition>() == 56);

pub trait Hardfork: Send + Sync {
    fn name(&self) -> &'static str;
}

#[inline(never)]
pub fn force_grow_one(
    v: &mut Vec<(Box<dyn Hardfork>, ForkCondition)>,
    x: (Box<dyn Hardfork>, ForkCondition),
) {
    v.push(x);
}
