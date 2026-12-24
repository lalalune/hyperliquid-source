//! Rebuild of the node #115 validator withdrawal signature step at 0x44d7210.
//! Names are ours. The external functions stand for callees checked by address.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};

/// The node allocates through jemalloc. Tests use the system allocator.
#[cfg(not(test))]
mod heap {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(at: *mut u8, size: usize, flags: i32);
    }
    struct Jemalloc;
    #[inline(always)]
    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            match flags(layout) {
                0 => unsafe { _rjem_malloc(layout.size()) },
                f => unsafe { _rjem_mallocx(layout.size(), f) },
            }
        }
        #[inline]
        unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(at, layout.size(), flags(layout)) }
        }
    }
    #[global_allocator]
    static HEAP: Jemalloc = Jemalloc;
}

/// Flat or tree storage, with the tree tag in the niche of the deque capacity.
pub mod map {
    use super::*;
    pub enum Map<K, V> {
        Flat(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }
    impl<K: Ord, V> Map<K, V> {
        #[inline]
        fn find(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
            rows.binary_search_by(|row| row.0.cmp(key))
        }
        #[inline]
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Map::Flat(rows) => match Self::find(rows, key) {
                    Ok(at) => rows.get(at).map(|row| &row.1),
                    Err(_) => None,
                },
                Map::Tree(tree) => tree.get(key),
            }
        }
        pub fn contains(&self, key: &K) -> bool {
            match self {
                Map::Flat(rows) => Self::find(rows, key).is_ok(),
                Map::Tree(tree) => tree.contains_key(key),
            }
        }
    }
}
pub use map::Map;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);
/// Uninhabited second voter kind, named by a panic string in the target.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoVoter {}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Signature(pub [u64; 9]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub user: Address,
    pub nonce: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Terms {
    pub destination: Address,
    pub usd: u64,
}
pub type Pending = Map<Terms, [u64; 8]>;
#[repr(C)]
pub struct Request {
    head: [u64; 5],
    terms: Pending,
}
#[repr(C)]
pub struct Signatures {
    head: [u64; 3],
    requests: Map<Key, Request>,
}
#[repr(C)]
pub struct Owner {
    head: [u64; 16],
    signatures: Signatures,
}
#[repr(C)]
pub struct History {
    head: [u64; 11],
    epoch: u64,
}
#[repr(C)]
pub struct Action {
    pub usd: u64,
    pub nonce: u64,
    pub signature: Signature,
    pub user: Address,
    pub destination: Address,
}
pub struct Voters {
    first: Option<Digest>,
    second: Option<NoVoter>,
}
pub struct Votes {
    first: Map<Digest, Signature>,
    second: Map<NoVoter, Signature>,
}
pub type Decision = Option<(Votes, Terms)>;

/// One-word error with a destructor (`anyhow::Error` in the node).
#[derive(Debug)]
pub struct Fault(std::ptr::NonNull<u8>);
impl Drop for Fault {
    #[inline]
    fn drop(&mut self) {
        fault_drop(self)
    }
}
/// Only the tags used here, the 418 niche, size and alignment are constrained.
#[repr(u16)]
pub enum Failure {
    Payload([u128; 6]) = 0,
    Recovery(Fault) = 0x7e,
    MissingRequest = 0x94,
    SignerMismatch = 0x12e,
    AmountOutOfRange(u64) = 0x154,
    Last = 417,
}
type Members = BTreeMap<[u64; 3], u64>;
/// Requests that validators sign. Tag 5 is built here. The others matter only
/// for the inlined drop; variant order follows bridge::BridgeRequest.
pub enum Typed {
    ModifyRole { user: Address, active: bool, nonce: u64 },
    ChangeDisputePeriod(u64, u64),
    ChangeBlockDuration(u64, u64),
    ChangeLockerThreshold(u64, u64),
    UpdateValidatorSet(Members),
    RequestWithdrawal { user: Address, destination: Address, usd: u64, nonce: u64 },
    Unlock(u64, Members),
    InvalidateWithdrawals(u64, Vec<Digest>),
}
pub struct Payload {
    source: String,
    rest: [u64; 8],
}
pub struct HashError([u64; 3]);
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Chain {
    A,
    B,
    C,
}

unsafe extern "Rust" {
    safe fn fault_drop(fault: &mut Fault);
    safe fn payload(request: &Typed, chain: Chain) -> Payload;
    safe fn external_digest(payload: &Payload) -> Result<Digest, HashError>;
    safe fn external_wrap(error: HashError) -> Fault;
    safe fn recover(signature: &Signature, digest: &Digest) -> Result<Address, Fault>;
    safe fn validator(history: &History, signer: &Address, epoch: u64) -> Result<Digest, Failure>;
    safe fn external_add(
        signatures: &mut Signatures, key: Key, terms: Terms, voters: Voters, signature: Signature,
        history: &History, count: u64,
    ) -> Decision;
}
/// Callees that the node reaches by direct calls.
pub mod calls {
    use super::*;
    #[inline(never)]
    pub fn digest(payload: &Payload) -> Result<Digest, HashError> {
        external_digest(payload)
    }
    #[inline(never)]
    pub fn wrap(error: HashError) -> Fault {
        external_wrap(error)
    }
    #[inline(never)]
    pub fn add(
        signatures: &mut Signatures, key: Key, terms: Terms, voters: Voters, signature: Signature,
        history: &History, count: u64,
    ) -> Decision {
        external_add(signatures, key, terms, voters, signature, history, count)
    }
    /// A second caller keeps the constant count in the interface of `add`.
    #[unsafe(no_mangle)]
    pub fn dynamic_add(
        signatures: &mut Signatures, key: Key, terms: Terms, voters: Voters, signature: Signature,
        history: &History, count: u64,
    ) -> Decision {
        add(signatures, key, terms, voters, signature, history, count)
    }
}
impl From<HashError> for Fault {
    #[inline]
    fn from(error: HashError) -> Self {
        calls::wrap(error)
    }
}

pub mod access {
    use super::*;
    pub fn terms<'a>(signatures: &'a Signatures, key: &Key) -> Option<&'a Pending> {
        signatures.requests.get(key).map(|request| &request.terms)
    }
    #[inline]
    pub fn is_pending(signatures: &Signatures, key: Key, wanted: Terms) -> bool {
        terms(signatures, &key).map_or(false, |pending| pending.contains(&wanted))
    }
}
pub mod signing {
    use super::*;
    pub fn recover_digest(signature: &Signature, digest: Digest) -> Result<Address, Fault> {
        recover(signature, &digest)
    }
    pub fn signer(signature: &Signature, payload: &Payload) -> Result<Address, Fault> {
        let digest = calls::digest(payload)?;
        recover_digest(signature, digest)
    }
}

#[unsafe(no_mangle)]
pub fn sign_withdrawal(
    owner: &mut Owner, chain: Chain, expected: &Address, action: &Action, history: &History,
) -> Result<(), Failure> {
    let &Action { usd, nonce, signature, user, destination } = action;
    if !(usd < bridge_limit::AMOUNT_LIMIT) {
        return Err(Failure::AmountOutOfRange(usd));
    }
    let key = Key { user, nonce };
    let payload = {
        let request = Typed::RequestWithdrawal { user, destination, usd, nonce };
        payload(&request, chain)
    };
    let signer = signing::signer(&signature, &payload).map_err(Failure::Recovery)?;
    if signer != *expected {
        return Err(Failure::SignerMismatch);
    }
    let voter = validator(history, expected, history.epoch)?;
    let terms = Terms { destination, usd };
    if !access::is_pending(&owner.signatures, key, terms) {
        return Err(Failure::MissingRequest);
    }
    let _decision = calls::add(
        &mut owner.signatures, key, terms, Voters { first: Some(voter), second: None }, signature, history, 1,
    );
    Ok(())
}
mod bridge_limit {
    pub const AMOUNT_LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
}

/// Other users of the same lookups and drop, which keep them out of line.
pub mod shared {
    use super::*;
    #[unsafe(no_mangle)]
    pub fn drop_members(members: Members) {
        drop(members)
    }
    #[unsafe(no_mangle)]
    pub fn take_request(map: &mut BTreeMap<Key, Request>, key: Key) -> Option<Request> {
        if !map.contains_key(&key) { None } else { map.remove(&key) }
    }
    #[unsafe(no_mangle)]
    pub fn take_terms(map: &mut BTreeMap<Terms, [u64; 8]>, key: Terms) -> Option<[u64; 8]> {
        if !map.contains_key(&key) { None } else { map.remove(&key) }
    }
    #[unsafe(no_mangle)]
    pub fn find_request(rows: &VecDeque<(Key, Request)>, key: &Key) -> Result<usize, usize> {
        rows.binary_search_by(|row| row.0.cmp(key))
    }
    #[unsafe(no_mangle)]
    pub fn find_terms(rows: &VecDeque<(Terms, [u64; 8])>, key: &Terms) -> Result<usize, usize> {
        rows.binary_search_by(|row| row.0.cmp(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Script {
        bad_digest: bool,
        bad_signature: bool,
        no_validator: bool,
        added: Vec<(Key, Terms, Option<Digest>, Signature, u64, u64)>,
        faults_dropped: usize,
    }
    thread_local!(static SCRIPT: RefCell<Script> = RefCell::default());
    const SIGNER: Address = Address([7; 20]);

    #[unsafe(no_mangle)]
    fn fault_drop(_: &mut Fault) {
        SCRIPT.with_borrow_mut(|s| s.faults_dropped += 1);
    }
    #[unsafe(no_mangle)]
    fn payload(request: &Typed, chain: Chain) -> Payload {
        let Typed::RequestWithdrawal { user, destination, usd, nonce } = request else { panic!("request kind") };
        assert!(matches!(chain, Chain::B));
        Payload { source: "a".into(), rest: [*usd, *nonce, user.0[0].into(), destination.0[0].into(), 0, 0, 0, 0] }
    }
    #[unsafe(no_mangle)]
    fn external_digest(payload: &Payload) -> Result<Digest, HashError> {
        assert_eq!((&*payload.source, &payload.rest[..4]), ("a", &[50, 9, 1, 2][..]));
        if SCRIPT.with_borrow(|s| s.bad_digest) { Err(HashError([3; 3])) } else { Ok(Digest([4; 32])) }
    }
    #[unsafe(no_mangle)]
    fn external_wrap(error: HashError) -> Fault {
        assert_eq!(error.0, [3; 3]);
        Fault(std::ptr::NonNull::dangling())
    }
    #[unsafe(no_mangle)]
    fn recover(signature: &Signature, digest: &Digest) -> Result<Address, Fault> {
        assert_eq!((signature.0, digest.0), ([5; 9], [4; 32]));
        if SCRIPT.with_borrow(|s| s.bad_signature) { Err(Fault(std::ptr::NonNull::dangling())) } else { Ok(SIGNER) }
    }
    #[unsafe(no_mangle)]
    fn validator(history: &History, signer: &Address, epoch: u64) -> Result<Digest, Failure> {
        assert_eq!((history.epoch, *signer), (epoch, SIGNER));
        if SCRIPT.with_borrow(|s| s.no_validator) { Err(Failure::Payload([6; 6])) } else { Ok(Digest([8; 32])) }
    }
    #[unsafe(no_mangle)]
    fn external_add(
        _: &mut Signatures, key: Key, terms: Terms, voters: Voters, signature: Signature,
        history: &History, count: u64,
    ) -> Decision {
        let first = voters.first;
        SCRIPT.with_borrow_mut(|s| s.added.push((key, terms, first, signature, history.epoch, count)));
        let rows = VecDeque::from([(Digest([8; 32]), signature)]);
        Some((Votes { first: Map::Flat(rows), second: Map::Tree(BTreeMap::new()) }, terms))
    }

    const KEY: Key = Key { user: Address([1; 20]), nonce: 9 };
    const TERMS: Terms = Terms { destination: Address([2; 20]), usd: 50 };
    fn action(usd: u64) -> Action {
        Action { usd, nonce: 9, signature: Signature([5; 9]), user: KEY.user, destination: TERMS.destination }
    }
    fn owner(tree: bool, key: Key, terms: Terms) -> Owner {
        fn one<K: Ord, V>(tree: bool, key: K, value: V) -> Map<K, V> {
            if tree { Map::Tree([(key, value)].into()) } else { Map::Flat([(key, value)].into()) }
        }
        let request = Request { head: [0; 5], terms: one(tree, terms, [0; 8]) };
        Owner { head: [0; 16], signatures: Signatures { head: [0; 3], requests: one(tree, key, request) } }
    }
    fn run(owner: &mut Owner, usd: u64, expected: Address) -> Result<(), Failure> {
        sign_withdrawal(owner, Chain::B, &expected, &action(usd), &History { head: [0; 11], epoch: 12 })
    }
    fn added() -> usize {
        SCRIPT.with_borrow(|s| s.added.len())
    }

    #[test]
    fn layout_matches_the_observed_offsets() {
        assert_eq!((size_of::<Failure>(), align_of::<Failure>()), (0x70, 16));
        assert_eq!(size_of::<Result<(), Failure>>(), 0x70);
        assert_eq!(std::mem::offset_of!(Owner, signatures), 0x80);
        assert_eq!(std::mem::offset_of!(Signatures, requests), 0x18);
        assert_eq!((size_of::<(Key, Request)>(), size_of::<(Terms, [u64; 8])>()), (0x68, 0x60));
        assert_eq!(std::mem::offset_of!(Action, user), 0x58);
        assert_eq!(std::mem::offset_of!(Action, destination), 0x6c);
        assert_eq!(std::mem::offset_of!(History, epoch), 0x58);
    }

    #[test]
    fn a_pending_withdrawal_gets_the_signature_in_both_map_forms() {
        for tree in [false, true] {
            SCRIPT.set(Script::default());
            assert!(run(&mut owner(tree, KEY, TERMS), 50, SIGNER).is_ok());
            let row = (KEY, TERMS, Some(Digest([8; 32])), Signature([5; 9]), 12, 1);
            assert_eq!(SCRIPT.with_borrow(|s| s.added.clone()), [row]);
        }
    }

    #[test]
    fn another_key_or_other_terms_are_not_pending() {
        let key = Key { nonce: 10, ..KEY };
        let terms = Terms { usd: 51, ..TERMS };
        for tree in [false, true] {
            for (key, terms) in [(key, TERMS), (KEY, terms)] {
                assert!(matches!(run(&mut owner(tree, key, terms), 50, SIGNER), Err(Failure::MissingRequest)));
            }
        }
        assert_eq!(added(), 0);
    }

    #[test]
    fn the_amount_limit_is_exclusive_and_checked_first() {
        const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
        for usd in [LIMIT, u64::MAX] {
            let result = run(&mut owner(false, KEY, TERMS), usd, SIGNER);
            assert!(matches!(result, Err(Failure::AmountOutOfRange(at)) if at == usd));
        }
        // One below the limit reaches the payload, whose stub accepts only 50.
        let below = std::panic::catch_unwind(|| run(&mut owner(false, KEY, TERMS), LIMIT - 1, SIGNER).is_ok());
        assert!(below.is_err());
    }

    #[test]
    fn signer_errors_stop_before_the_tracker() {
        SCRIPT.set(Script { bad_digest: true, ..Script::default() });
        assert!(matches!(run(&mut owner(false, KEY, TERMS), 50, SIGNER), Err(Failure::Recovery(_))));
        SCRIPT.set(Script { bad_signature: true, ..Script::default() });
        assert!(matches!(run(&mut owner(false, KEY, TERMS), 50, SIGNER), Err(Failure::Recovery(_))));
        assert_eq!(SCRIPT.with_borrow(|s| s.faults_dropped), 1);
        SCRIPT.set(Script::default());
        let other = Address([9; 20]);
        assert!(matches!(run(&mut owner(false, KEY, TERMS), 50, other), Err(Failure::SignerMismatch)));
        SCRIPT.set(Script { no_validator: true, ..Script::default() });
        let result = run(&mut owner(false, KEY, TERMS), 50, SIGNER);
        assert!(matches!(result, Err(Failure::Payload(words)) if words == [6; 6]));
        assert_eq!(added(), 0);
    }
}
