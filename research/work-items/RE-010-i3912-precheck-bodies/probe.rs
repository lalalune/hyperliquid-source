//! Linux #115 MultiSig prechecks at 0x4d90ee0 and 0x4d915c0.
//! The admission probes and partial exchange layout adapt the MIT-licensed
//! RE-008-node115-staking-identity-batch-2/probe.rs. See README.md for scope.
#![allow(dead_code, improper_ctypes)]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::sync::LazyLock;

use indexmap::IndexMap;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[repr(transparent)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

// --- listed address sets ----------------------------------------------------

#[derive(Clone, Copy)]
pub struct Root {
    node: NonZeroUsize,
    height: usize,
}

/// Lazily built ordered set: a B-tree root, its length and two further words.
#[repr(C)]
pub struct ListedSet {
    root: Option<Root>,
    len: usize,
    rest: [u64; 2],
}

pub enum Search {
    Found(Root, usize),
    Missing(Root, usize),
}

/// Contract: the B-tree search at 0x149e4b0.
#[inline(never)]
fn search(root: Root, key: &Address) -> Search {
    listed_search(root, key)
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
pub struct Action {
    // The precheck compares the low word. The class getter reads the whole tag.
    pub tag: u32,
    pub high: u32,
    pub rest: [u64; 38],
}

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
    PayloadError([u8; 110]) = 0x7e,
    NotValidator = 0x7f,
    Refused = 0x81,
    Unsupported = 0x121,
    NoAccount = 0x123,
    Threshold = 0x125,
    BadOuter = 0x12b,
    NotL1 = 0x12c,
    BadInner = 0x12d,
    TooLong(*const Wrapper) = 0x158,
    Last = 0x1a1,
}

#[repr(C)]
pub struct EpochStates(pub [u64; 12]);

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
    pub unknown_0: [u64; 0x3f0 / 8],
    pub second: IndexMap<Address, Extra>,
    pub gap: [u64; GAP],
    pub unknown_1: [u8; 0x7c0 - 0x438],
    pub rows: Vec<Row>,
    pub unknown_2: [u8; 0x968 - 0x7d8],
    pub l1: IndexMap<Address, UserEntry>,
    pub unknown_l1: [u8; 0xb9a - 0x9b0],
    pub chain: Chain,
    pub unknown_3: [u8; 0x3b80 - 0xb9b],
    pub agents: IndexMap<Address, Address>,
    pub unknown_4: [u8; 0x3f08 - 0x3bc8],
    pub epochs: EpochStates,
    pub unknown_5: [u8; 0x4018 - 0x3f68],
    pub accounts: Accounts,
}

pub type Narrow = Exchange<0>;
pub type Wide = Exchange<{ 0xb70 / 8 }>;

unsafe extern "Rust" {
    safe fn listed_search(root: Root, key: &Address) -> Search;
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

#[repr(C)]
pub struct Wrapper {
    pub signatures: Vec<SignatureSlot>,
    pub inner: Box<Action>,
    pub user: Address,
    pub outer: Address,
    pub chain_id: [u8; 32],
}

#[repr(C)]
pub struct SignatureSlot(pub [u64; 9]);

pub struct Context {
    pub vault: Option<Address>,
    pub nonce: u64,
    pub expires_after: Option<u64>,
}

unsafe extern "Rust" {
    /// Opaque boundary at 0x36c3180. This probe only prepares the arguments.
    safe fn payload_signer(
        inner: &Action,
        chain: Chain,
        user: Address,
        outer: Address,
        context: &Context,
        row: &SignatureSlot,
    ) -> Result<Address, UserError>;
}

#[derive(Default)]
pub struct Account {
    pub authorized: BTreeSet<Address>,
    pub threshold: u64,
}

pub enum Accounts {
    Small(VecDeque<(Address, Account)>),
    Large(BTreeMap<Address, Account>),
}

impl Accounts {
    #[inline]
    fn get(&self, key: &Address) -> Option<&Account> {
        match self {
            Accounts::Small(q) => q
                .binary_search_by(|e| e.0.cmp(key))
                .ok()
                .and_then(|i| q.get(i))
                .map(|e| &e.1),
            Accounts::Large(m) => m.get(key),
        }
    }
}
impl<const GAP: usize> Exchange<GAP> {
    #[inline]
    fn account(&self, user: Address) -> Option<&Account> {
        self.accounts.get(&user)
    }
    #[inline]
    fn l1_user(&self, user: Address) -> bool {
        self.l1.contains_key(&user)
    }
}

/// Value shape inferred only from the 96-byte bucket and its key at +72.
pub struct UserEntry(pub [u64; 8]);

macro_rules! precheck {
    ($name:ident,$exchange:ty,$admit:path) => {
        #[unsafe(no_mangle)]
        pub fn $name(
            wrapper: &mut Wrapper,
            exchange: &$exchange,
            vault: Option<Address>,
            nonce: u64,
            expires_after: Option<u64>,
            authenticated: Address,
        ) -> Result<Address, UserError> {
            use UserError::*;
            let outer = wrapper.outer;
            let inner = &*wrapper.inner;
            if inner.tag == 0xba {
                return Err(Unsupported);
            }
            if authenticated != outer {
                return Err(BadOuter);
            }
            // Force separate reads of the same borrowed field. The wrapper is never mutated.
            let user = Cell::from_mut(&mut wrapper.user);
            let chain = exchange.chain;
            if !matches!(
                signer_class(inner),
                SignerClass::Anyone | SignerClass::KnownUser
            ) {
                return Err(Unsupported);
            }
            let account = exchange.account(user.get()).ok_or(NoAccount)?;
            if !exchange.l1_user(wrapper.outer) {
                return Err(NotL1);
            }
            let resolved = $admit(inner, &wrapper.outer, exchange)?;
            if !account.authorized.contains(&resolved) {
                return Err(BadOuter);
            }
            // The admitted outer signer does not count toward the threshold.
            let mut unique = BTreeSet::new();
            if wrapper.signatures.len() > 10 {
                return Err(TooLong(wrapper));
            }
            for row in &wrapper.signatures {
                let context = Context {
                    vault,
                    nonce,
                    expires_after,
                };
                let mut signer =
                    payload_signer(inner, chain, user.get(), wrapper.outer, &context, row)?;
                if !account.authorized.contains(&signer) {
                    return Err(BadInner);
                }
                // Move out of the membership scratch slot into the by-value insertion.
                unique.insert(std::mem::take(&mut signer));
            }
            if (unique.len() as u64) < account.threshold {
                return Err(Threshold);
            }
            Ok(user.get())
        }
    };
}
precheck!(precheck_narrow, Narrow, admit_narrow);
precheck!(precheck_wide, Wide, admit_wide);

#[unsafe(no_mangle)]
pub fn user_entry_index(map: &mut IndexMap<Address, UserEntry>, key: Address) -> usize {
    map.entry(key).index()
}
