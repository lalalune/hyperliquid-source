//! Protected data and replies. Offsets, sizes and ownership are modeled; the names are descriptive.
use sampler::{Address, Map, Vault};
use std::{hint::black_box, mem::offset_of, sync::LazyLock};

/// Forced after a read that waited and held for more than three seconds. Its own module makes it its own codegen unit.
pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

/// 0x470-byte state: the chain box sits at +0x450.
#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}
#[repr(C)]
pub struct Chain {
    pub pad0: [u8; 0x80],
    pub option: [u64; 2],
    pub pad1: [u8; 0x670 - 0x90],
    pub prices: [u64; 3],
    pub pad2: [u8; 0x1330 - 0x688],
    pub clearinghouses: crate::collectors::clearinghouses::Clearinghouses,
    pub pad3: [u8; 0x1588 - 0x1348],
    pub vaults: Map<Address, Vault>,
    pub pad4: [u8; 0x480],
    pub proposals: Map<[u8; 32], Proposal>,
}
const _: () = {
    assert!(offset_of!(Chain, option) == 0x80 && offset_of!(Chain, prices) == 0x670);
    assert!(offset_of!(Chain, clearinghouses) == 0x1330 && offset_of!(Chain, vaults) == 0x1588);
    assert!(offset_of!(Chain, proposals) == 0x1a28);
    assert!(size_of::<(Address, Vault)>() == 0xd0 && offset_of!((Address, Vault), 1) == 0x18);
    assert!(size_of::<([u8; 32], Proposal)>() == 0xa0 && offset_of!(([u8; 32], Proposal), 1) == 0x20);
    assert!(size_of::<(Address, Vote)>() == 40 && offset_of!((Address, Vote), 1) == 0x18);
    assert!(offset_of!(Vault, name) == 0x20 && offset_of!(Vault, leader) == 0xa0 && offset_of!(Vault, closed) == 0xb4);
    assert!(size_of::<VaultRow>() == 0x30 && size_of::<VoteRow>() == 0x30 && size_of::<EquityRow>() == 40);
};

/// One proposal: 0x80 bytes, votes at +0x30.
#[repr(C)]
pub struct Proposal {
    pub head: [u64; 6],
    pub votes: Map<Address, Vote>,
    pub tail: [u64; 6],
}
#[derive(Clone, Copy)]
pub struct Vote {
    pub amount: u64,
    pub kind: u8,
}

/// Reply row of leadingVaults.
pub struct VaultRow {
    pub address: Address,
    pub name: String,
}
pub type VoteRow = ([u8; 32], Vote);
/// Reply row of userVaultEquities.
pub struct EquityRow {
    pub vault: Address,
    pub equity: f64,
    pub time: u64,
}
