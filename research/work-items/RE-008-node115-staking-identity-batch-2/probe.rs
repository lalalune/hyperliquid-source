//! Independent Rust probes for four node #115 signer-admission functions.
//!
//! - `admit_narrow`       0x4d907c0..0x4d909a3 (483 B)
//! - `admit_wide`         0x4d909b0..0x4d90b93 (483 B)
//! - `known_user_narrow`  0x55fedb0..0x55fefc4 (532 B)
//! - `known_user_wide`    0x55feb90..0x55feda4 (532 B)
//!
//! The "wide" pair reads a record with 0xb70 further bytes after the second map.
//! Functions marked "contract" only fix a callee's ABI. Their bodies are opaque
//! and earn no credit. See README.md for the binary evidence behind each type.
#![allow(dead_code, improper_ctypes)]

use std::hash::{Hash, Hasher};
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::LazyLock;

use indexmap::IndexMap;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct Address([u8; 20]);

impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

// --- listed address sets ----------------------------------------------------

#[derive(Clone, Copy)]
pub struct Root {
    node: NonNull<u8>,
    height: usize,
}

/// Lazily built ordered set: a B-tree root, its length and two further words.
#[repr(C)]
pub struct ListedSet {
    root: Option<Root>,
    len: usize,
    rest: [u64; 2],
}

unsafe impl Send for ListedSet {}
unsafe impl Sync for ListedSet {}

pub enum Search {
    Found(Root, usize),
    Missing(Root, usize),
}

/// Contract: the B-tree search at 0x149e4b0.
#[inline(never)]
fn search(root: Root, key: &Address) -> Search {
    black_box((root, key));
    black_box(Search::Missing(root, 0))
}

impl ListedSet {
    #[inline]
    fn contains(&self, key: &Address) -> bool {
        match self.root {
            None => false,
            Some(root) => matches!(search(root, key), Search::Found(..)),
        }
    }
}

// --- records ----------------------------------------------------------------

#[repr(C)]
pub struct Action([u64; 4]);

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

/// Signer rule of an action, as returned by the class getter.
pub enum SignerClass {
    Validator { or_listed: bool },
    Anyone,
    KnownUser,
    Refused,
}

/// Only the variants these functions build are named. The 128-bit payload
/// reproduces the 112-byte size and 16-byte alignment.
#[repr(u16)]
pub enum UserError {
    Wide([u128; 6]) = 0,
    UnknownUser(Address) = 0x5b,
    NotValidator = 0x7f,
    Refused = 0x81,
    Last = 0x1a1,
}

#[repr(C)]
pub struct EpochStates([u64; 12]);

/// Map values whose fields these functions never read.
pub struct Member([u64; 15]);
pub struct Extra([u64; 10]);

#[repr(C)]
pub struct Row {
    head: [u64; 12],
    members: IndexMap<Address, Member>,
    tail: [u8; 0x510 - 0xa8],
}

#[repr(C)]
pub struct Exchange<const GAP: usize> {
    unknown_0: [u64; 0x3f0 / 8],
    second: IndexMap<Address, Extra>,
    gap: [u64; GAP],
    unknown_1: [u8; 0x7c0 - 0x438],
    rows: Vec<Row>,
    unknown_2: [u8; 0xb9a - 0x7d8],
    chain: Chain,
    unknown_3: [u8; 0x3b80 - 0xb9b],
    agents: IndexMap<Address, Address>,
    unknown_4: [u8; 0x3f08 - 0x3bc8],
    epochs: EpochStates,
}

type Narrow = Exchange<0>;
type Wide = Exchange<{ 0xb70 / 8 }>;

unsafe extern "Rust" {
    /// Slot 0x64e7860 -> 0x36c2030.
    safe fn signer_class(action: &Action) -> SignerClass;
    /// Slot 0x64e4e38 -> 0x36c8430.
    safe fn is_active_signer(epochs: &EpochStates, signer: &Address) -> bool;
    /// Slots 0x64dfff8 -> 0x64efc80 and 0x64e0000 -> 0x64efcb0.
    safe static MAINNET_LISTED: LazyLock<ListedSet>;
    safe static OTHER_LISTED: LazyLock<ListedSet>;
}

#[inline]
fn listed_set(chain: Chain) -> &'static LazyLock<ListedSet> {
    match chain {
        Chain::Mainnet => &MAINNET_LISTED,
        _ => &OTHER_LISTED,
    }
}

#[inline]
fn is_listed(chain: Chain, signer: &Address) -> bool {
    listed_set(chain).contains(&{ *signer })
}

impl Row {
    #[inline]
    fn has_member(&self, user: Address) -> bool {
        self.members.contains_key(&user)
    }
}

impl<const GAP: usize> Exchange<GAP> {
    #[inline]
    fn agent_owner(&self, user: Address) -> Option<Address> {
        self.agents.get(&user).copied()
    }

    #[inline]
    fn in_second(&self, user: Address) -> bool {
        self.second.contains_key(&user)
    }

    /// An agent resolves to its owner; any other known user is returned as is.
    #[inline(always)]
    fn known_user(&self, user: Address) -> Result<Address, UserError> {
        if let Some(owner) = self.agent_owner(user) {
            return Ok(owner);
        }
        if self.rows.iter().any(|row| row.has_member(user)) || self.in_second(user) {
            Ok(user)
        } else {
            Err(UserError::UnknownUser(user))
        }
    }
}

// --- 0x55fedb0, 0x55feb90 ---------------------------------------------------

#[unsafe(no_mangle)]
#[inline(never)]
pub fn known_user_narrow(exchange: &Narrow, user: Address) -> Result<Address, UserError> {
    exchange.known_user(user)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn known_user_wide(exchange: &Wide, user: Address) -> Result<Address, UserError> {
    exchange.known_user(user)
}

// --- 0x4d907c0, 0x4d909b0 ---------------------------------------------------

macro_rules! admission_gate {
    ($name:ident, $exchange:ty, $known_user:path) => {
        #[unsafe(no_mangle)]
        pub fn $name(
            action: &Action,
            user: &Address,
            exchange: &$exchange,
        ) -> Result<Address, UserError> {
            let mut signer = *user;
            match signer_class(action) {
                SignerClass::Validator { or_listed } => {
                    if !is_active_signer(&exchange.epochs, user)
                        && !(or_listed && is_listed(exchange.chain, user))
                    {
                        return Err(UserError::NotValidator);
                    }
                }
                SignerClass::Anyone => {}
                SignerClass::KnownUser => signer = $known_user(exchange, *user)?,
                SignerClass::Refused => return Err(UserError::Refused),
            }
            Ok(signer)
        }
    };
}

admission_gate!(admit_narrow, Narrow, known_user_narrow);
admission_gate!(admit_wide, Wide, known_user_wide);

// Further users of each generic map helper, so none is folded into one caller.
#[unsafe(no_mangle)]
pub fn keep_member(map: &mut IndexMap<Address, Member>, key: Address) -> usize {
    map.entry(key).index()
}

#[unsafe(no_mangle)]
pub fn keep_extra(map: &mut IndexMap<Address, Extra>, key: Address) -> usize {
    map.entry(key).index()
}

#[unsafe(no_mangle)]
pub fn keep_agent(map: &mut IndexMap<Address, Address>, key: Address) -> usize {
    map.entry(key).index()
}
