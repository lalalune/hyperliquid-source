//! Model of nine node #115 `consensus` functions. MIT. Names are descriptive.
use rules::*;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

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

/// Serialization of payloads.
pub mod codec {
    use super::*;

    /// The serializer's error, 32 bytes with its `Ok` tag at eight.
    pub enum EncodeError {
        UnexpectedEnd,
        Borrowed { type_name: &'static str },
        Other(&'static str),
        OtherString(String),
        InvalidPath,
        Io { inner: std::io::Error, index: usize },
        LockFailed { type_name: &'static str },
        InvalidSystemTime { inner: std::time::SystemTimeError, time: Box<std::time::SystemTime> },
    }

    /// Stand-in for the serializer.
    #[inline(never)]
    pub fn encode(value: &&Payload, limit: Option<usize>) -> Result<Vec<u8>, EncodeError> {
        black_box((value, limit));
        assert!(black_box(true));
        Err(EncodeError::UnexpectedEnd)
    }
}

/// Hashing and checking signed payloads.
pub mod digest {
    use super::codec::{encode, EncodeError};
    use super::signed::{Signable, Signer};
    use super::*;
    use std::time::Instant;

    /// Another user of two drop functions, so that they stay out of line.
    #[inline(never)]
    pub fn discard_errors(error: std::io::Error, other: EncodeError, again: std::io::Error) {
        drop((error, again));
        drop(other)
    }
    struct Hash(Digest);
    /// The argument is borrowed as bytes after the sponge is set up.
    fn keccak256(bytes: impl AsRef<[u8]>) -> Hash {
        let mut output = [0; 32];
        let mut hasher = Keccak::v256();
        hasher.update(bytes.as_ref());
        hasher.finalize(&mut output);
        Hash(output)
    }
    fn hash(parts: [Vec<u8>; 2]) -> Digest {
        let hash = keccak256(parts.concat());
        hash.0
    }
    /// The digest of the domain string and the serialized payload. An encoding failure
    /// counts as no bytes. The time taken is measured and not used.
    #[inline(never)]
    pub fn digest(payload: &Payload) -> Digest {
        let domain = b"Hyperliquid Consensus Payload".to_vec();
        let start = Instant::now();
        let bytes = {
            let encoded = encode(&payload, None);
            let _ = start.elapsed();
            match encoded {
                Ok(bytes) => bytes,
                Err(_error) => Vec::new(),
            }
        };
        hash([domain, bytes])
    }
    fn contains<V>(map: &L1Map<Address, V>, key: Address) -> bool {
        match map {
            L1Map::Small(ring) => ring.binary_search_by(|(k, _)| k.cmp(&key)).is_ok(),
            L1Map::Large(tree) => tree.contains_key(&key),
        }
    }
    fn check(payload: &Payload, signer: Address, signature: &Signature, stakes: &L1Map<Address, u64>) -> bool {
        if !contains(stakes, signer) {
            return false;
        }
        let digest = digest(payload);
        match recover(signature, digest) {
            Ok(address) => address == signer,
            Err(_) => false,
        }
    }
    pub trait HighQc {
        fn high_qc(&self) -> &Qc;
    }
    impl HighQc for Parent {
        fn high_qc(&self) -> &Qc {
            match self {
                Parent::Qc(qc) => qc,
                Parent::Tc { tc, extra } => extra.as_ref().unwrap_or(&tc.high_qc),
            }
        }
    }
    fn verify_signed<T: Signable + Signer>(body: &T, signature: &Signature, stakes: &L1Map<Address, u64>) -> bool {
        check(&body.payload(), *body.signer(), signature, stakes)
    }
    #[inline(never)]
    pub fn check_block(signed: &Signed<Block>, validators: &Validators) -> Result<(), Error> {
        let block = &signed.body;
        let stakes = validators.stakes(block.parent.high_qc().word40)?;
        if !verify_signed(block, &signed.signature, stakes) {
            return Err(Error::BadSignature);
        }
        block_rules(block, validators)
    }
}

/// Writes at most 10,000 bytes of a value.
pub mod limited {
    use std::fmt::{self, Debug, Display, Formatter, Write};

    pub struct Limited<T>(pub T);
    struct Writer<'a, 'b> {
        out: &'a mut Formatter<'b>,
        left: usize,
    }
    impl Write for Writer<'_, '_> {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            if self.left == 0 {
                return Ok(());
            }
            let mut end = self.left.min(text.len());
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            self.left = if end < text.len() { 0 } else { self.left - end };
            self.out.write_str(&text[..end])
        }
    }
    impl<T: Debug> Debug for Limited<T> {
        fn fmt(&self, f: &mut Formatter) -> fmt::Result {
            let mut writer = Writer { out: f, left: 10_000 };
            write!(writer, "{:?}", self.0)?;
            if writer.left == 0 { writer.out.write_str("[...]") } else { Ok(()) }
        }
    }
    impl<T: Display> Display for Limited<T> {
        fn fmt(&self, f: &mut Formatter) -> fmt::Result {
            let mut writer = Writer { out: f, left: 10_000 };
            write!(writer, "{}", self.0)?;
            if writer.left == 0 { writer.out.write_str("[...]") } else { Ok(()) }
        }
    }
}

/// Read by the block checks from another unit, so that it is inlined late.
pub mod rounds {
    use super::*;

    /// `#[cold]` only keeps it away from the MIR inliner, so that LLVM sees a function.
    #[cold]
    fn parent_round(parent: &Parent) -> u64 {
        match parent {
            Parent::Qc(qc) => qc.word30,
            Parent::Tc { tc, .. } => tc.round,
        }
    }
    pub trait Rounds {
        fn round(&self) -> u64;
    }
    impl Rounds for Block {
        fn round(&self) -> u64 {
            parent_round(&self.parent).saturating_add(1)
        }
    }
}

/// The checks that follow a block's signature.
pub mod block {
    use super::digest::{digest, HighQc};
    use super::limited::Limited;
    use super::rounds::Rounds;
    use super::signed::{Signable, Validate};
    use super::*;

    /// The overflow path computes the sum again with saturation.
    fn advance(round: u64, delta: u64) -> u64 {
        let (sum, overflow) = round.overflowing_add(delta);
        if overflow {
            round.saturating_add(delta)
        } else {
            sum
        }
    }
    trait Final {
        fn is_final(&self, round: u64) -> bool;
    }
    impl Final for Validators {
        fn is_final(&self, round: u64) -> bool {
            let a = advance(self.word20, 2000);
            let b = advance(self.word60, 200).saturating_add(1);
            round < a.max(b)
        }
    }
    impl Validate for Tc {
        /// Stand-in for the timeout certificate check.
        #[inline(never)]
        fn validate(&self, validators: &Validators) -> Result<(), Error> {
            black_box((self, validators));
            assert!(black_box(true));
            Err(Error::V04)
        }
    }

    /// Insertion into the set, true if the hash was there. It is a function of its own in #115.
    #[inline(never)]
    fn insert(set: &mut BTreeSet<Digest>, hash: Digest) -> bool {
        !set.insert(hash)
    }
    fn repeats(set: &mut BTreeSet<Digest>, hash: &Digest) -> bool {
        insert(set, *hash)
    }

    fn warning() -> Level {
        let mut level = Level::default();
        level.1 = true;
        level
    }

    #[inline(never)]
    pub fn check_rules(block: &Block, validators: &Validators) -> Result<(), Error> {
        let round = block.round();
        let set_round = block.parent.high_qc().word40;
        let expected = validators.proposer(round, set_round)?;
        if block.proposer != expected {
            let hash = digest(&block.payload());
            let proposer = block.proposer;
            let is_final = validators.is_final(set_round);
            log(
                warning(),
                format_args!(
                    "{} @@ [block_hash: {:?}] @ [round: {:?}] @ [proposer: {:?}] @ [expected_proposer: {:?}] @ [validator_set_is_final: {:?}]",
                    Limited(format_args!("Unexpected proposer for block")),
                    Limited(&hash),
                    Limited(&round),
                    Limited(&proposer),
                    Limited(&expected),
                    Limited(&is_final),
                ),
                std::panic::Location::caller(),
            );
            return Err(Error::WrongProposer { proposer, expected });
        }
        if block.transactions.len() > 100 {
            return Err(Error::TooManyTransactions(block.transactions.len()));
        }
        let mut seen = BTreeSet::new();
        for hash in &block.transactions {
            if repeats(&mut seen, hash) {
                return Err(Error::DuplicateTransaction(*hash));
            }
        }
        let (tc, extra) = match &block.parent {
            Parent::Qc(qc) => return qc.validate(validators),
            Parent::Tc { tc, extra } => (tc, extra),
        };
        if let Some(qc) = extra {
            if qc.word30 <= tc.high_qc.word30 || qc.word30 >= tc.round {
                return Err(Error::ExtraRound(qc.word30));
            }
        }
        tc.validate(validators)?;
        if let Some(qc) = extra {
            qc.validate(validators)?;
        }
        Ok(())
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

    pub trait Signer {
        fn signer(&self) -> &Address;
    }
    impl Signer for Block {
        fn signer(&self) -> &Address {
            &self.proposer
        }
    }
    impl Signer for TimeoutBody {
        fn signer(&self) -> &Address {
            &self.address
        }
    }
    pub trait Validate {
        fn validate(&self, validators: &Validators) -> Result<(), Error>;
    }
    impl Validate for Qc {
        /// Stand-in for the certificate check.
        #[inline(never)]
        fn validate(&self, validators: &Validators) -> Result<(), Error> {
            black_box((self, validators));
            assert!(black_box(true));
            Err(Error::V04)
        }
    }
    fn check_timeout_rounds(body: &TimeoutBody, validators: &Validators) -> Result<(), Error> {
        let observed = Hardfork { version: body.context_a, round: body.context_b };
        if observed != validators.hardfork {
            return Err(Error::HardforkMismatch { observed, current: validators.hardfork });
        }
        if body.high_qc.word30 >= body.round {
            return Err(Error::V0a);
        }
        body.high_qc.validate(validators)
    }
    fn check_timeout(timeout: &Signed<TimeoutBody>, validators: &Validators) -> Result<(), Error> {
        let body = &timeout.body;
        let stakes = validators.stakes(body.high_qc.word40)?;
        let payload = body.payload();
        if !verify(&payload, body.signer(), &timeout.signature, stakes) {
            return Err(Error::BadSignature);
        }
        check_timeout_rounds(body, validators)
    }
    /// Returns the timeout unchanged if it and its certificate pass.
    #[inline(never)]
    pub fn admit_timeout(timeout: Signed<TimeoutBody>, validators: &Validators) -> Result<Signed<TimeoutBody>, Error> {
        check_timeout(&timeout, validators)?;
        Ok(timeout)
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
    black_box(discard::<BTreeSet<Digest>> as fn(_, _));
    black_box(block::check_rules as fn(_, _) -> _);
    black_box(digest::discard_errors as fn(_, _, _));
    black_box(digest::check_block as fn(_, _) -> _);
    black_box(digest::digest as fn(_) -> _);
    black_box(<[Vec<u8>]>::concat::<u8> as fn(_) -> _);
    black_box(signed::admit_timeout as fn(_, _) -> _);

    black_box(read::<Address, Signature> as fn(_, _));
    black_box(discard::<std::io::Error> as fn(_, _));
    black_box(codec::encode as fn(_, _) -> _);
}
