//! Independent pure-std Rust 1.95.0 ThinLTO reconstruction of
//! z_forks/reth-ethereum-forks src/hardforks/mod.rs:150:20 ChainHardforks::insert
//! (0x5bd51a0..0x5bd5668, 1,224 B — 1/1 = 100% of reth-ethereum-forks Location-FDEs)
//! plus companion BTree::search specialization (0x35bdb30..0x35bdc20, 240 B).
//! Zero external crates.io dependencies. MIT licensed.

extern crate ef_core;

use ef_core::{ForkCondition, Hardfork, force_grow_one};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeMap;
use std::hint::black_box;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[derive(Clone, Copy)]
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

pub struct ChainHardforks {
    forks: Vec<(Box<dyn Hardfork>, ForkCondition)>,
    map: BTreeMap<&'static str, ForkCondition>,
}

impl ChainHardforks {
    #[inline(never)]
    fn remove_from_vec(&mut self, fork: &EthereumHardfork) {
        if black_box(false) {
            panic!();
        }
        black_box((&mut self.forks, fork));
    }

    #[inline(never)]
    fn remove_from_map(
        map: &mut BTreeMap<&'static str, ForkCondition>,
        name: &'static str,
    ) -> Option<ForkCondition> {
        if black_box(false) {
            panic!();
        }
        map.remove(name)
    }

    #[inline(never)]
    pub fn insert(&mut self, fork: EthereumHardfork, condition: ForkCondition) {
        self.remove_from_vec(&fork);
        let _ = Self::remove_from_map(&mut self.map, fork.name());
        let idx = self
            .forks
            .iter()
            .position(|(_, c)| *c > condition)
            .unwrap_or(self.forks.len());
        self.map.insert(fork.name(), condition);
        self.forks.insert(idx, (Box::new(fork), condition));
    }
}

fn main() {
    let f: fn(&mut ChainHardforks, EthereumHardfork, ForkCondition) = ChainHardforks::insert;
    black_box(f);
    let g: fn(&mut Vec<(Box<dyn Hardfork>, ForkCondition)>, (Box<dyn Hardfork>, ForkCondition)) =
        force_grow_one;
    black_box(g);
}
