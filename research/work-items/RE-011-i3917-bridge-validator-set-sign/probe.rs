//! Rebuild of the node #115 validator set signature step at 0x44d69f0.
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
pub enum Map<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);
/// Uninhabited second voter kind, named by a panic string in the target.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoVoter {}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Signature(pub [u64; 9]);

pub type Members = BTreeMap<[u64; 3], u64>;
#[derive(Clone)]
pub struct Set {
    pub members: Members,
    pub epoch: u64,
}
#[repr(C)]
pub struct Signatures([u64; 11]);
#[repr(C)]
pub struct Owner {
    head: [u64; 30],
    signatures: Signatures,
}
#[repr(C)]
pub struct History {
    head: [u64; 11],
    epoch: u64,
}
#[repr(C)]
pub struct Action {
    pub set: Set,
    pub signature: Signature,
}
pub struct Voters {
    first: Option<Digest>,
    second: Option<NoVoter>,
}
pub struct Votes {
    first: Map<Digest, Signature>,
    second: Map<NoVoter, Signature>,
}
pub type Decision = Option<Votes>;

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
    WrongSet = 0x37,
    Recovery(Fault) = 0x7e,
    SignerMismatch = 0x12e,
    Last = 417,
}
/// Requests that validators sign. Tag 4 is built here. The others matter only
/// for the inlined drop; variant order follows bridge::BridgeRequest.
pub enum Typed {
    ModifyRole { user: Address, active: bool, nonce: u64 },
    ChangeDisputePeriod(u64, u64),
    ChangeBlockDuration(u64, u64),
    ChangeLockerThreshold(u64, u64),
    UpdateValidatorSet(Set),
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
    safe fn check_range(set: &Set) -> Result<(), Failure>;
    safe fn next_set(history: &History, epoch: u64) -> Result<Set, Failure>;
    safe fn external_add(
        signatures: &mut Signatures, epoch: u64, voters: Voters, signature: Signature,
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
        signatures: &mut Signatures, epoch: u64, voters: Voters, signature: Signature,
        history: &History, count: u64,
    ) -> Decision {
        external_add(signatures, epoch, voters, signature, history, count)
    }
    /// A second caller keeps the constant count in the interface of `add`.
    #[unsafe(no_mangle)]
    pub fn dynamic_add(
        signatures: &mut Signatures, epoch: u64, voters: Voters, signature: Signature,
        history: &History, count: u64,
    ) -> Decision {
        add(signatures, epoch, voters, signature, history, count)
    }
}
impl From<HashError> for Fault {
    #[inline]
    fn from(error: HashError) -> Self {
        calls::wrap(error)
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
pub mod check {
    use super::*;
    pub fn checked(set: Set) -> Result<Set, Failure> {
        check_range(&set)?;
        Ok(set)
    }
}
pub mod compare {
    use super::*;
    pub fn same(a: &Set, b: &Set) -> bool {
        a.members == b.members && a.epoch == b.epoch
    }
    /// The signed set must be the one the history gives for its epoch.
    pub fn matches(history: &History, set: &Set) -> Result<(), Failure> {
        let next = next_set(history, set.epoch)?;
        if same(set, &next) { Ok(()) } else { Err(Failure::WrongSet) }
    }
}
pub mod copy {
    use super::*;
    pub fn copy(set: &Set) -> Set {
        set.clone()
    }
}

#[unsafe(no_mangle)]
pub fn sign_validator_set(
    owner: &mut Owner, chain: Chain, expected: &Address, action: Action, history: &History,
) -> Result<(), Failure> {
    let voter = validator(history, expected, history.epoch)?;
    let Action { set, signature } = action;
    let set = check::checked(set)?;
    let payload = {
        let request = Typed::UpdateValidatorSet(copy::copy(&set));
        payload(&request, chain)
    };
    let signer = signing::signer(&signature, &payload).map_err(Failure::Recovery)?;
    if signer != *expected {
        return Err(Failure::SignerMismatch);
    }
    compare::matches(history, &set)?;
    let epoch = set.epoch;
    let tracker = &mut owner.signatures;
    let _decision =
        calls::add(tracker, epoch, Voters { first: Some(voter), second: None }, signature, history, 1);
    Ok(())
}

/// Other users of the same tree functions, which keep them out of line.
pub mod shared {
    use super::*;
    #[unsafe(no_mangle)]
    pub fn use_members(a: &Members, b: &Members, c: Members) -> (bool, Members) {
        let result = (a == b, a.clone());
        drop(c);
        result
    }
    #[unsafe(no_mangle)]
    pub fn drop_members(members: Members) {
        drop(members)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Script {
        bad_range: bool,
        bad_digest: bool,
        bad_signature: bool,
        no_validator: bool,
        /// Epoch and members of the set that the history returns.
        next: Option<(u64, Vec<([u64; 3], u64)>)>,
        added: Vec<(u64, Option<Digest>, Signature, u64, u64)>,
        calls: Vec<&'static str>,
        faults_dropped: usize,
    }
    thread_local!(static SCRIPT: RefCell<Script> = RefCell::default());
    const SIGNER: Address = Address([7; 20]);
    const MEMBERS: [([u64; 3], u64); 2] = [([1; 3], 10), ([2; 3], 20)];

    fn called(name: &'static str) {
        SCRIPT.with_borrow_mut(|s| s.calls.push(name));
    }
    #[unsafe(no_mangle)]
    fn fault_drop(_: &mut Fault) {
        SCRIPT.with_borrow_mut(|s| s.faults_dropped += 1);
    }
    #[unsafe(no_mangle)]
    fn validator(history: &History, signer: &Address, epoch: u64) -> Result<Digest, Failure> {
        called("validator");
        assert_eq!((history.epoch, epoch), (12, 12));
        assert!(signer.0[0] >= 7);
        if SCRIPT.with_borrow(|s| s.no_validator) { Err(Failure::Payload([6; 6])) } else { Ok(Digest([8; 32])) }
    }
    #[unsafe(no_mangle)]
    fn check_range(set: &Set) -> Result<(), Failure> {
        called("range");
        assert_eq!(set.epoch, 13);
        if SCRIPT.with_borrow(|s| s.bad_range) { Err(Failure::Payload([9; 6])) } else { Ok(()) }
    }
    #[unsafe(no_mangle)]
    fn payload(request: &Typed, chain: Chain) -> Payload {
        called("payload");
        let Typed::UpdateValidatorSet(set) = request else { panic!("request kind") };
        assert!(matches!(chain, Chain::B));
        assert!(set.epoch == 13 && set.members == Members::from(MEMBERS));
        Payload { source: "a".into(), rest: [4; 8] }
    }
    #[unsafe(no_mangle)]
    fn external_digest(payload: &Payload) -> Result<Digest, HashError> {
        assert_eq!((&*payload.source, payload.rest), ("a", [4; 8]));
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
    fn next_set(history: &History, epoch: u64) -> Result<Set, Failure> {
        called("next");
        assert_eq!((history.epoch, epoch), (12, 13));
        match SCRIPT.with_borrow(|s| s.next.clone()) {
            Some((epoch, rows)) => Ok(Set { members: rows.into_iter().collect(), epoch }),
            None => Err(Failure::Payload([2; 6])),
        }
    }
    #[unsafe(no_mangle)]
    fn external_add(
        _: &mut Signatures, epoch: u64, voters: Voters, signature: Signature, history: &History, count: u64,
    ) -> Decision {
        called("add");
        SCRIPT.with_borrow_mut(|s| s.added.push((epoch, voters.first, signature, history.epoch, count)));
        let rows = VecDeque::from([(Digest([8; 32]), signature)]);
        Some(Votes { first: Map::Flat(rows), second: Map::Tree(BTreeMap::new()) })
    }

    fn run(script: Script, expected: Address) -> Result<(), Failure> {
        SCRIPT.set(script);
        let mut owner = Owner { head: [0; 30], signatures: Signatures([0; 11]) };
        let set = Set { members: MEMBERS.into(), epoch: 13 };
        let action = Action { set, signature: Signature([5; 9]) };
        sign_validator_set(&mut owner, Chain::B, &expected, action, &History { head: [0; 11], epoch: 12 })
    }
    fn good() -> Script {
        Script { next: Some((13, MEMBERS.to_vec())), ..Script::default() }
    }
    fn calls() -> Vec<&'static str> {
        SCRIPT.with_borrow(|s| s.calls.clone())
    }

    #[test]
    fn layout_matches_the_observed_offsets() {
        assert_eq!((size_of::<Failure>(), align_of::<Failure>()), (0x70, 16));
        assert_eq!((size_of::<Result<(), Failure>>(), size_of::<Result<Set, Failure>>()), (0x70, 0x70));
        assert_eq!((size_of::<Set>(), std::mem::offset_of!(Set, epoch)), (0x20, 0x18));
        assert_eq!(std::mem::offset_of!(Action, signature), 0x20);
        assert_eq!(std::mem::offset_of!(Owner, signatures), 0xf0);
        assert_eq!(std::mem::offset_of!(History, epoch), 0x58);
        assert_eq!((size_of::<Payload>(), size_of::<Typed>()), (0x58, 0x40));
    }

    #[test]
    fn the_expected_next_set_gets_the_signature() {
        assert!(run(good(), SIGNER).is_ok());
        let row = (13, Some(Digest([8; 32])), Signature([5; 9]), 12, 1);
        assert_eq!(SCRIPT.with_borrow(|s| s.added.clone()), [row]);
        assert_eq!(calls(), ["validator", "range", "payload", "next", "add"]);
    }

    #[test]
    fn another_epoch_or_other_members_are_the_wrong_set() {
        let mut power = MEMBERS.to_vec();
        power[1].1 += 1;
        for next in [(14, MEMBERS.to_vec()), (13, power), (13, MEMBERS[..1].to_vec()), (13, vec![])] {
            let result = run(Script { next: Some(next), ..Script::default() }, SIGNER);
            assert!(matches!(result, Err(Failure::WrongSet)));
            assert_eq!(calls().last(), Some(&"next"));
        }
    }

    #[test]
    fn errors_from_the_history_and_the_range_check_pass_through() {
        let cases = [
            (Script { no_validator: true, ..good() }, 6, 1),
            (Script { bad_range: true, ..good() }, 9, 2),
            (Script { next: None, ..good() }, 2, 4),
        ];
        for (script, word, count) in cases {
            assert!(matches!(run(script, SIGNER), Err(Failure::Payload(words)) if words == [word; 6]));
            assert_eq!(calls().len(), count);
        }
    }

    #[test]
    fn signer_errors_stop_before_the_comparison() {
        assert!(matches!(run(Script { bad_digest: true, ..good() }, SIGNER), Err(Failure::Recovery(_))));
        assert_eq!(calls(), ["validator", "range", "payload"]);
        assert!(matches!(run(Script { bad_signature: true, ..good() }, SIGNER), Err(Failure::Recovery(_))));
        assert_eq!(SCRIPT.with_borrow(|s| s.faults_dropped), 1);
        assert!(matches!(run(good(), Address([9; 20])), Err(Failure::SignerMismatch)));
        assert_eq!(calls(), ["validator", "range", "payload"]);
    }
}
