//! Model of eight node #115 `consensus` functions. MIT. Names are descriptive.
use rules::*;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::sync::Arc;

/// Sized jemalloc entry points under their prefixed names. Alignments of at most
/// sixteen bytes that do not exceed the size need no flags.
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

/// The fields of the consensus state that these methods read.
#[repr(C)]
pub struct State {
    _a: [u64; 23],
    pub seen: [u64; 89],
    pub committed: u64,
    _b: [u64; 7],
    pub queue: Vec<Message>,
    _c: [u64; 105],
    pub high_qc: Qc,
    pub validators: Validators2,
    pub round: u64,
    pub height: u64,
    _f: u64,
    pub key: Key,
    _g: [u64; 24],
    pub address: Address,
}
/// 0x788..0xae0
#[repr(C)]
pub struct Validators2 {
    _a: [u64; 10],
    pub context_a: u64,
    pub context_b: u64,
    _b: [u64; 10],
    pub last_tc: Option<Tc>,
    _d: u64,
    pub timed_out: bool,
    _e: [u64; 65],
}
const _: () = {
    assert!(std::mem::offset_of!(State, seen) == 0xb8);
    assert!(std::mem::offset_of!(State, committed) == 0x380);
    assert!(std::mem::offset_of!(State, queue) == 0x3c0);
    assert!(std::mem::offset_of!(State, high_qc) == 0x720);
    assert!(std::mem::offset_of!(State, validators) == 0x788);
    assert!(std::mem::offset_of!(State, validators.context_a) == 0x7d8);
    assert!(std::mem::offset_of!(State, validators.last_tc) == 0x838);
    assert!(std::mem::offset_of!(State, validators.timed_out) == 0x8d0);
    assert!(std::mem::offset_of!(State, round) == 0xae0);
    assert!(std::mem::offset_of!(State, key) == 0xaf8);
    assert!(std::mem::offset_of!(State, address) == 0xbc0);
    assert!(std::mem::size_of::<Message>() == 376 && std::mem::size_of::<Signed<TimeoutBody>>() == 224);
};

#[inline(never)]
fn record(seen: &mut [u64; 89], round: u64, mut digest: Digest) {
    black_box((seen, round, &mut digest));
    assert!(black_box(true));
}

/// The digest of a signed payload. Its body is a stand-in.
pub mod digest {
    use super::*;
    #[inline(never)]
    pub fn digest(payload: &Payload) -> Digest {
        black_box(payload);
        assert!(black_box(true));
        [0; 32]
    }
    /// In another unit than its callers, so that it is inlined late.
    pub fn sign_payload(payload: &Payload, key: &Key) -> Signature {
        key.sign(digest(payload))
    }
}

pub mod signed {
    use super::*;

    pub trait Signable {
        fn payload(&self) -> Payload<'_>;
    }
    impl Signable for Block {
        fn payload(&self) -> Payload<'_> {
            Payload::Block(self)
        }
    }
    impl Signable for Vote {
        fn payload(&self) -> Payload<'_> {
            Payload::Vote(self)
        }
    }
    impl Signable for Status {
        fn payload(&self) -> Payload<'_> {
            Payload::Status(self)
        }
    }
    impl Signable for Peer {
        fn payload(&self) -> Payload<'_> {
            Payload::Peer(self)
        }
    }
    impl Signable for TimeoutBody {
        fn payload(&self) -> Payload<'_> {
            Payload::Timeout(Box::new(TimeoutPayload {
                context_a: self.context_a,
                context_b: self.context_b,
                round: self.round,
                certificate_round: self.high_qc.word30,
                address: self.address,
            }))
        }
    }

    /// Signs the payload of a value and keeps the value.
    #[inline(never)]
    pub fn sign<T: Signable>(body: T, key: &Key) -> Signed<T> {
        let payload = body.payload();
        let signature = digest::sign_payload(&payload, key);
        Signed { signature, body }
    }

    pub trait Signer {
        fn signer(&self) -> &Address;
    }
    impl Signer for Vote {
        fn signer(&self) -> &Address {
            &self.address
        }
    }
    fn verify_signed<T: Signable + Signer>(item: &Signed<T>, stakes: &L1Map<Address, u64>) -> bool {
        let payload = item.body.payload();
        verify(&payload, item.body.signer(), &item.signature, stakes)
    }
    fn check_vote(vote: &Signed<Vote>, validators: &Validators) -> Result<(), Error> {
        let body = &vote.body;
        let stakes = validators.stakes(body.grandparent)?;
        if !verify_signed(vote, stakes) {
            return Err(Error::BadSignature);
        }
        if body.hardfork != validators.hardfork {
            return Err(Error::HardforkMismatch { observed: body.hardfork, current: validators.hardfork });
        }
        let (round, parent, grandparent) = (body.round, body.parent, body.grandparent);
        if grandparent > parent || body.hardfork.round > grandparent || parent >= round {
            return Err(Error::OutOfOrder { round, parent, grandparent });
        }
        Ok(())
    }
    /// Returns the vote unchanged if it passes.
    #[inline(never)]
    pub fn admit_vote(vote: Signed<Vote>, validators: &Validators) -> Result<Signed<Vote>, Error> {
        check_vote(&vote, validators)?;
        Ok(vote)
    }
}

impl State {
    #[inline(never)]
    fn advance(&mut self, round: u64, tc: Option<Tc>) -> bool {
        black_box((&self, round, &tc));
        assert!(black_box(true));
        black_box(true)
    }
    #[inline(never)]
    pub fn process_qc(&mut self, qc: Qc) -> bool {
        let round = qc.word30;
        record(&mut self.seen, round, qc.digest);
        if round > self.high_qc.word30 {
            self.high_qc = qc;
        }
        self.advance(round, None)
    }
    #[inline(never)]
    pub fn send_timeout(&mut self) {
        let body = TimeoutBody {
            address: self.address,
            context_a: self.validators.context_a,
            context_b: self.validators.context_b,
            round: self.round,
            high_qc: self.high_qc.clone(),
        };
        let timeout = signed::sign(body, &self.key);
        self.validators.timed_out = true;
        self.queue.push(Message::Timeout(timeout));
        if let Some(tc) = &self.validators.last_tc {
            self.queue.push(Message::Tc(tc.clone()));
        }
    }
}

#[inline(never)]
fn tc_parents(tc: &Tc, other: &Tc, round: u64, out: &mut Vec<Parent>) {
    out.push(Parent::Tc { tc: tc.clone(), extra: None });
    if round > 7 {
        out.push(Parent::Tc { tc: other.clone(), extra: None })
    }
}
/// Another user of a drop function, so that it stays out of line.
#[inline(never)]
fn discard<T>(value: T, values: &mut Vec<T>) {
    values.clear();
    drop(value)
}

/// Reading a tree by value keeps its step function out of line.
#[inline(never)]
fn read<K, V>(tree: BTreeMap<K, V>, each: fn(K, V)) {
    for (k, v) in tree {
        each(k, v)
    }
}

fn main() {
    black_box(signed::admit_vote as fn(_, _) -> _);
    black_box(signed::sign::<Block> as fn(_, _) -> _);
    black_box(signed::sign::<Vote> as fn(_, _) -> _);
    black_box(signed::sign::<Status> as fn(_, _) -> _);
    black_box(signed::sign::<Peer> as fn(_, _) -> _);

    black_box(read::<Address, Signature> as fn(_, _));
    black_box(State::process_qc as fn(_, _) -> _);
    black_box(State::send_timeout as fn(_));
    black_box(tc_parents as fn(_, _, _, _));
    black_box(enqueue as fn(_, _));
    black_box(discard::<Message> as fn(_, _));
    black_box(discard::<ExchangeError> as fn(_, _));
    black_box(discard::<Qc> as fn(_, _));
    black_box(discard::<Parent> as fn(_, _));
    black_box(find::<Address, u64> as fn(_, _) -> _);
    black_box(<BTreeMap<Address, Signature> as Clone>::clone as fn(_) -> _);
    black_box(<VecDeque<(Address, Signature)> as Clone>::clone as fn(_) -> _);
    black_box(<BTreeMap<Address, TimeoutSignature> as Clone>::clone as fn(_) -> _);
    black_box(<VecDeque<(Address, TimeoutSignature)> as Clone>::clone as fn(_) -> _);
    black_box(<BTreeSet<Address> as Clone>::clone as fn(_) -> _);
}
