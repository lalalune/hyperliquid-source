// SPDX-License-Identifier: MIT
#![allow(dead_code, unused_variables)]

//! Model of the HyperEVM precompile provider spec switch at node #115 `0x2a6b7a0..0x2a6b875` (213 B).
//! The provider types, the spec table and the OnceLock slot array are copied unchanged from
//! research/work-items/RE-011-i3918-precompile-routing/provider.rs (which reconstructs 0x38be4a0 and
//! 0x38be800); only `evm_read_precompile_provider_set_spec` and the extern declaration are new here.
//! The address-set builder is declared extern because node 115 reaches it through GOT slot 0x64e7158.

use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

pub type Address = [u8; 20];

#[derive(Clone, Default)]
pub struct FixedSeedBuildHasher(pub u64);

pub struct FixedSeedHasher(u64);

impl Hasher for FixedSeedHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x517cc1b727220a95).wrapping_add(b as u64);
        }
    }
}

impl BuildHasher for FixedSeedBuildHasher {
    type Hasher = FixedSeedHasher;

    #[inline]
    fn build_hasher(&self) -> FixedSeedHasher {
        FixedSeedHasher(self.0)
    }
}

#[repr(transparent)]
pub struct AddrSet(pub HashSet<Address, FixedSeedBuildHasher>);

impl AddrSet {
    #[inline(never)]
    fn clone_inner(&self) -> Self {
        core::hint::black_box(&self.0);
        Self(self.0.clone())
    }
}

#[repr(C)]
pub struct ReadPrecompileEntry {
    pub addr: Address,
    pub func: fn(),
}

macro_rules! mk_stub {
    ($name:ident, $id:expr) => {
        #[inline(never)]
        fn $name() {
            core::hint::black_box($id);
        }
    };
}

mk_stub!(cb_0800, 0u8);
mk_stub!(cb_0813, 1u8);
mk_stub!(cb_0801, 2u8);
mk_stub!(cb_0802, 3u8);
mk_stub!(cb_0803, 4u8);
mk_stub!(cb_0804, 5u8);
mk_stub!(cb_0805, 6u8);
mk_stub!(cb_0806, 7u8);
mk_stub!(cb_0807, 8u8);
mk_stub!(cb_0808, 9u8);
mk_stub!(cb_0809, 10u8);
mk_stub!(cb_080a, 11u8);
mk_stub!(cb_080b, 12u8);
mk_stub!(cb_080c, 13u8);
mk_stub!(cb_080d, 14u8);
mk_stub!(cb_080e, 15u8);
mk_stub!(cb_080f, 16u8);
mk_stub!(cb_0810, 17u8);
mk_stub!(cb_0811, 18u8);
mk_stub!(cb_0812, 19u8);
mk_stub!(cb_0814, 20u8);

static READ_PRECOMPILE_ENTRIES: [ReadPrecompileEntry; 21] = [
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x00], func: cb_0800 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x13], func: cb_0813 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x01], func: cb_0801 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x02], func: cb_0802 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x03], func: cb_0803 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x04], func: cb_0804 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x05], func: cb_0805 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x06], func: cb_0806 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x07], func: cb_0807 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x08], func: cb_0808 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x09], func: cb_0809 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0a], func: cb_080a },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0b], func: cb_080b },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0c], func: cb_080c },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0d], func: cb_080d },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0e], func: cb_080e },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0f], func: cb_080f },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x10], func: cb_0810 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x11], func: cb_0811 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x12], func: cb_0812 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x14], func: cb_0814 },
];

#[repr(C)]
pub struct StdPrecompiles {
    pub map_words: [u64; 5],
    pub addresses: AddrSet,
    pub metadata_word: u64,
}

#[repr(C)]
pub struct ProviderView<'a> {
    pub inner: &'a StdPrecompiles,
}

/// Reconstructs `0x38be4a0..0x38be7f6` (854 B).
#[inline(never)]
pub fn evm_read_precompile_addresses_set(view: &ProviderView<'_>) -> AddrSet {
    let mut set = view.inner.addresses.clone_inner();
    set.0.extend(READ_PRECOMPILE_ENTRIES.iter().map(|e| e.addr));
    set
}

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum SpecId {
    Frontier = 0,
    FrontierThawing = 1,
    Homestead = 2,
    DaoFork = 3,
    Tangerine = 4,
    SpuriousDragon = 5,
    Byzantium = 6,
    Constantinople = 7,
    Petersburg = 8,
    Istanbul = 9,
    MuirGlacier = 10,
    Berlin = 11,
    London = 12,
    Merge = 13,
    Shanghai = 14,
}

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum PrecompileSpecId {
    Homestead = 0,
    Byzantium = 1,
    Istanbul = 2,
    Berlin = 3,
    Cancun = 4,
    Prague = 5,
    Osaka = 6,
}

static SPEC_TO_PRECOMPILE: [PrecompileSpecId; 15] = [
    PrecompileSpecId::Homestead,
    PrecompileSpecId::Homestead,
    PrecompileSpecId::Homestead,
    PrecompileSpecId::Homestead,
    PrecompileSpecId::Byzantium,
    PrecompileSpecId::Byzantium,
    PrecompileSpecId::Istanbul,
    PrecompileSpecId::Berlin,
    PrecompileSpecId::Berlin,
    PrecompileSpecId::Berlin,
    PrecompileSpecId::Berlin,
    PrecompileSpecId::Cancun,
    PrecompileSpecId::Prague,
    PrecompileSpecId::Osaka,
    PrecompileSpecId::Osaka,
];

#[inline(never)]
fn init_std_precompiles(spec: PrecompileSpecId) -> StdPrecompiles {
    core::hint::black_box(spec);
    StdPrecompiles {
        map_words: [0; 5],
        addresses: AddrSet(HashSet::with_hasher(FixedSeedBuildHasher(0))),
        metadata_word: 0,
    }
}

#[repr(C)]
pub struct PrecompileProvider {
    pub inner: &'static StdPrecompiles,
    pub spec: SpecId,
    pub addresses: AddrSet,
    pub extra_ctx: [u64; 11],
}

impl StdPrecompiles {
    #[inline(always)]
    fn new(ps: PrecompileSpecId) -> &'static Self {
        static PRECOMPILE_SLOTS: [OnceLock<StdPrecompiles>; 7] = [
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
        ];
        PRECOMPILE_SLOTS[ps as usize].get_or_init(|| init_std_precompiles(ps))
    }
}

/// Reconstructs `0x38be800..0x38bebe6` (998 B).
#[inline(never)]
pub fn evm_read_precompile_provider_ctor(
    spec: SpecId,
    extra_ctx: &[u64; 11],
) -> PrecompileProvider {
    let inner = StdPrecompiles::new(SPEC_TO_PRECOMPILE[spec as usize]);
    let mut addresses = inner.addresses.clone_inner();
    addresses.0.extend(READ_PRECOMPILE_ENTRIES.iter().map(|e| e.addr));
    PrecompileProvider {
        inner,
        spec,
        addresses,
        extra_ctx: *extra_ctx,
    }
}

// External edge: the address-set builder at node 0x38be4a0, reached through GOT slot 0x64e7158.
extern "Rust" {
    fn read_precompile_addresses_set(p: &PrecompileProvider) -> AddrSet;
}

/// Model of `0x2a6b7a0..0x2a6b875` (213 B): switch the provider to a new spec.
#[inline(never)]
pub fn evm_read_precompile_provider_set_spec(p: &mut PrecompileProvider, spec: SpecId) -> bool {
    let changed = spec as u8 != p.spec as u8;
    if changed {
        p.inner = StdPrecompiles::new(SPEC_TO_PRECOMPILE[spec as usize]);
        p.spec = spec;
        p.addresses = unsafe { read_precompile_addresses_set(p) };
    }
    changed
}

pub fn call() -> usize { evm_read_precompile_provider_set_spec as usize }
