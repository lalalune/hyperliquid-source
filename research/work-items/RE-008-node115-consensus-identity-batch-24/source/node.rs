//! Model of node #115 `consensus` functions. MIT. Names are descriptive.
use rules::*;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

/// Sized jemalloc entry points under their prefixed names. Alignments of at most
/// sixteen bytes that do not exceed the size need no flags.
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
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
    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        match align_flags(&Layout::from_size_align_unchecked(size, layout.align())) {
            0 => _rjem_realloc(ptr, size),
            flags => _rjem_rallocx(ptr, size, flags),
        }
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

/// Serialization of payloads: bincode 2's trait design with a byte limit in the configuration.
pub mod codec {
    use super::*;
    use sink::VecWriter;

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
    #[derive(Clone, Copy)]
    pub struct Configuration {
        pub limit: Option<usize>,
    }
    pub trait Writer {
        fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
        fn address(&mut self, address: &Address) -> Result<(), EncodeError>;
        fn word(&mut self, word: &u32) -> Result<(), EncodeError>;
    }
    #[inline]
    fn variant<W: Writer>(writer: &mut W, value: u32) -> Result<(), EncodeError> {
        if value < 251 {
            writer.write(&[value as u8])
        } else if value <= u16::MAX as u32 {
            writer.write(&[251])?;
            writer.write(&(value as u16).to_le_bytes())
        } else {
            writer.write(&[252])?;
            writer.write(&value.to_le_bytes())
        }
    }
    #[derive(Default)]
    pub struct SizeWriter {
        pub bytes_written: usize,
    }
    impl Writer for SizeWriter {
        #[inline]
        fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
            self.bytes_written += bytes.len();
            Ok(())
        }
        #[inline]
        fn address(&mut self, address: &Address) -> Result<(), EncodeError> {
            self.write(address)
        }
        #[inline]
        fn word(&mut self, word: &u32) -> Result<(), EncodeError> {
            self.bytes_written += if *word < 251 { 1 } else if *word <= u16::MAX as u32 { 3 } else { 5 };
            Ok(())
        }
    }
    impl Writer for VecWriter {
        #[inline(always)]
        fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
            self.inner.extend_from_slice(bytes);
            Ok(())
        }
        #[inline(never)]
        fn address(&mut self, address: &Address) -> Result<(), EncodeError> {
            self.write(address)
        }
        #[inline(never)]
        fn word(&mut self, word: &u32) -> Result<(), EncodeError> {
            variant(self, *word)
        }
    }
    pub struct Encoder<W> {
        writer: W,
        config: Configuration,
    }
    pub trait Encode {
        fn encode<W: PeerWriter>(&self, e: &mut Encoder<W>) -> Result<(), EncodeError>;
    }
    /// One byte below 251, else a marker and two, four or eight bytes.
    #[inline(never)]
    fn varint<W: Writer>(writer: &mut W, value: u64) -> Result<(), EncodeError> {
        if value < 251 {
            writer.write(&[value as u8])
        } else if value <= u16::MAX as u64 {
            writer.write(&[251])?;
            writer.write(&(value as u16).to_le_bytes())
        } else if value <= u32::MAX as u64 {
            writer.write(&[252])?;
            writer.write(&(value as u32).to_le_bytes())
        } else {
            writer.write(&[253])?;
            writer.write(&value.to_le_bytes())
        }
    }
    impl Encode for u64 {
        #[inline]
        fn encode<W: PeerWriter>(&self, e: &mut Encoder<W>) -> Result<(), EncodeError> {
            varint(&mut e.writer, *self)
        }
    }
    impl Encode for u32 {
        #[inline]
        fn encode<W: PeerWriter>(&self, e: &mut Encoder<W>) -> Result<(), EncodeError> {
            e.writer.word(self)
        }
    }
    impl Encode for Address {
        #[inline]
        fn encode<W: PeerWriter>(&self, e: &mut Encoder<W>) -> Result<(), EncodeError> {
            e.writer.address(self)
        }
    }
    macro_rules! boundary {
        ($($t:ty),*) => {$(impl Encode for $t {
            /// Stand-in. The bodies are compared in earlier packets.
            #[inline(never)]
            fn encode<W: PeerWriter>(&self, e: &mut Encoder<W>) -> Result<(), EncodeError> {
                black_box((self as *const $t as usize, e));
                assert!(black_box(true));
                Err(EncodeError::UnexpectedEnd)
            }
        })*};
    }
    boundary!(Block, Vote, TimeoutPayload, Status);
    use super::peer::peer_fields;
    pub trait PeerWriter: Writer + Sized {
        fn peer(peer: &Peer, e: &mut Encoder<Self>) -> Result<(), EncodeError>;
    }
    impl PeerWriter for VecWriter {
        #[inline(never)]
        fn peer(peer: &Peer, e: &mut Encoder<Self>) -> Result<(), EncodeError> {
            peer_fields(peer, e)
        }
    }
    impl Encode for Peer {
        #[inline]
        fn encode<W: PeerWriter>(&self, e: &mut Encoder<W>) -> Result<(), EncodeError> {
            W::peer(self, e)
        }
    }
    impl Encode for Payload<'_> {
        #[inline]
        fn encode<W: PeerWriter>(&self, e: &mut Encoder<W>) -> Result<(), EncodeError> {
            match self {
                Payload::Block(x) => { e.writer.write(&[0])?; x.encode(e)?; Ok(()) }
                Payload::Vote(x) => { e.writer.write(&[1])?; x.encode(e)?; Ok(()) }
                Payload::Timeout(x) => { e.writer.write(&[2])?; x.encode(e)?; Ok(()) }
                Payload::Status(x) => { e.writer.write(&[3])?; x.encode(e)?; Ok(()) }
                Payload::Peer(x) => { e.writer.write(&[4])?; x.encode(e)?; Ok(()) }
            }
        }
    }
    impl<T: Encode> Encode for &T {
        #[inline]
        fn encode<W: PeerWriter>(&self, e: &mut Encoder<W>) -> Result<(), EncodeError> {
            T::encode(self, e)
        }
    }

    /// The first pass counts bytes and the second fills a vector of that capacity.
    #[inline(never)]
    pub fn encode<T: Encode>(value: &T, config: Configuration) -> Result<Vec<u8>, EncodeError> {
        let size = {
            let mut counter = Encoder { config, writer: SizeWriter::default() };
            value.encode(&mut counter)?;
            counter.writer.bytes_written
        };
        let mut encoder = Encoder { writer: VecWriter::with_capacity(size), config };
        value.encode(&mut encoder)?;
        Ok(encoder.writer.inner)
    }
}

/// Peer messages.
pub mod peer {
    use super::codec::*;
    use super::*;

    pub fn peer_fields<W: PeerWriter>(peer: &Peer, e: &mut Encoder<W>) -> Result<(), EncodeError> {
        peer.first.encode(e)?;
        peer.second.encode(e)?;
        peer.code.encode(e)?;
        peer.value.encode(e)?;
        Ok(())
    }
    impl PeerWriter for SizeWriter {
        fn peer(peer: &Peer, e: &mut Encoder<Self>) -> Result<(), EncodeError> {
            peer_fields(peer, e)
        }
    }
}

/// Iteration over either form of the map, and building one from entries.
pub mod map {
    use super::*;
    use std::collections::{btree_map, vec_deque};

    pub enum Iter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Iter::Small(entries) => entries.next().map(|(k, v)| (k, v)),
                Iter::Large(entries) => step(entries),
            }
        }
    }
    /// The tree's own step, which #115 also calls out of line.
    #[inline(never)]
    fn step<'a, K, V>(entries: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        entries.next()
    }
    #[inline]
    pub fn iter<K, V>(map: &L1Map<K, V>) -> Iter<'_, K, V> {
        match map {
            L1Map::Small(entries) => Iter::Small(entries.iter()),
            L1Map::Large(entries) => Iter::Large(entries.iter()),
        }
    }
    #[inline]
    pub fn keys<K, V>(map: &L1Map<K, V>) -> impl Iterator<Item = &K> {
        iter(map).map(|(k, _)| k)
    }
    #[inline]
    pub fn values<K, V>(map: &L1Map<K, V>) -> impl Iterator<Item = &V> {
        iter(map).map(|(_, v)| v)
    }
    pub fn contains<V>(map: &L1Map<Address, V>, key: Address) -> bool {
        match map {
            L1Map::Small(ring) => ring.binary_search_by(|(k, _)| k.cmp(&key)).is_ok(),
            L1Map::Large(tree) => tree.get(&key).is_some(),
        }
    }
    /// References to every entry, in order.
    #[inline(never)]
    fn references<K, V>(tree: &BTreeMap<K, V>) -> Vec<(&K, &V)> {
        tree.iter().collect()
    }
    /// Entries split for parallel iteration: both halves of the ring, or a list of references.
    pub enum Entries<'a, K, V> {
        Small(&'a [(K, V)], &'a [(K, V)]),
        Large(Vec<(&'a K, &'a V)>),
    }
    #[inline(never)]
    pub fn entries<K, V>(map: &L1Map<K, V>) -> Entries<'_, K, V> {
        match map {
            L1Map::Small(ring) => {
                let (a, b) = ring.as_slices();
                Entries::Small(a, b)
            }
            L1Map::Large(tree) => Entries::Large(references(tree)),
        }
    }
    /// Sorted by key, the last of equal keys kept, a ring up to 64 entries.
    #[inline(never)]
    fn build<K: Ord, V>(mut entries: Vec<(K, V)>) -> L1Map<K, V> {
        order(&mut entries);
        entries.dedup_by(|later, kept| {
            let same = later.0 == kept.0;
            if same {
                std::mem::swap(later, kept);
            }
            same
        });
        sorted(entries)
    }
    fn sorted<K: Ord, V>(entries: Vec<(K, V)>) -> L1Map<K, V> {
        if entries.len() > 64 {
            L1Map::Large(entries.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(entries);
            ring.shrink_to_fit();
            L1Map::Small(ring)
        }
    }
    /// The exported entry to `build`, which stays private to this unit.
    #[cold]
    pub fn assemble<K: Ord, V>(entries: Vec<(K, V)>) -> L1Map<K, V> {
        build(entries)
    }
    impl<K: Ord, V> FromIterator<(K, V)> for Built<K, V> {
        #[inline]
        fn from_iter<I: IntoIterator<Item = (K, V)>>(entries: I) -> Self {
            Built(assemble(entries.into_iter().collect()))
        }
    }
    pub struct Built<K, V>(pub L1Map<K, V>);
}

/// Timeout certificates.
pub mod timeout {
    use super::map::{contains, entries, keys, Built, Entries};
    use super::*;

    /// The signers, if all of them hold stake.
    #[inline(never)]
    fn signers<V>(stakes: &L1Map<Address, u64>, signatures: &L1Map<Address, V>) -> Result<BTreeSet<Address>, Error> {
        if let Some(address) = keys(signatures).find(|address| !contains(stakes, **address)) {
            return Err(Error::UnknownSigner(*address));
        }
        Ok(keys(signatures).copied().collect())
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
    struct Map<I, F> { base: I, op: F }
    trait Run: Sized {
        fn map<F: Fn(&Address, &TimeoutSignature) -> Result<(), Error>>(self, op: F) -> Map<Self, F> { Map { base: self, op } }
    }
    impl Run for Entries<'_, Address, TimeoutSignature> {}
    impl<F: Fn(&Address, &TimeoutSignature) -> Result<(), Error>> Map<Entries<'_, Address, TimeoutSignature>, F> {
        #[inline(never)]
        fn run(self) -> Result<(), Error> {
            black_box(&self.base);
            (self.op)(&[0; 20], black_box(&TimeoutSignature { round: 0, signature: Signature { r: [0; 4], s: [0; 4], v: 0 } }))?;
            assert!(black_box(true));
            Err(Error::V04)
        }
    }
    #[inline(never)]
    fn check_one(h: &Hardfork, tc: &Tc, stakes: &L1Map<Address, u64>, a: &Address, s: &TimeoutSignature) -> Result<(), Error> {
        black_box((h, tc, stakes, a, s));
        Err(Error::V04)
    }
    impl Validate for Tc {
        #[inline(never)]
        fn validate(&self, validators: &Validators) -> Result<(), Error> {
            let stakes = validators.stakes(self.high_qc.word40)?;
            let signers = signers(stakes, &self.signatures)?;
            let Some(highest) = super::map::iter(&self.signatures).map(|(_, s)| s).map(|s| s.round).max() else {
                return Err(Error::V08);
            };
            if self.high_qc.word30 != highest || highest >= self.round {
                return Err(Error::V0b);
            }
            if !validators.quorum(stakes, &signers) {
                return Err(Error::V08);
            }
            self.high_qc.validate(validators)?;
            let hardfork = validators.hardfork;
            entries(&self.signatures).map(|a, s| check_one(&hardfork, self, stakes, a, s)).run()
        }
    }
    /// The certificate with the highest round and every signature. No timeouts give none.
    #[inline(never)]
    pub fn certify(round: u64, timeouts: Vec<Signed<TimeoutBody>>) -> Option<Tc> {
        let high_qc = timeouts.iter().map(|t| &t.body.high_qc).max_by_key(|qc| qc.word30)?.clone();
        let signatures = timeouts
            .into_iter()
            .map(|t| (t.body.address, TimeoutSignature { round: t.body.high_qc.word30, signature: t.signature }))
            .collect::<Built<_, _>>()
            .0;
        Some(Tc { round, high_qc, signatures })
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

#[inline(never)]
fn read_set(set: BTreeSet<Address>, each: fn(Address)) {
    for k in set {
        each(k)
    }
}

#[inline(never)]
fn tree(a: Vec<(Address, TimeoutSignature)>) -> BTreeMap<Address, TimeoutSignature> {
    a.into_iter().collect()
}
/// Other users of library functions, so that they stay out of line.
#[inline(never)]
fn visit<V>(tree: &BTreeMap<Address, V>, each: fn(&Address, &V)) {
    for (k, v) in tree {
        each(k, v)
    }
}
#[inline(never)]
fn search(ring: &VecDeque<(Address, u64)>, key: &Address) -> bool {
    ring.binary_search_by(|(k, _)| k.cmp(key)).is_ok()
}

fn main() {
    black_box(visit::<TimeoutSignature> as fn(_, _));
    black_box(search as fn(_, _) -> _);
    black_box(tree as fn(_) -> _);
    use timeout::Validate;
    black_box(codec::encode::<&Payload> as fn(_, _) -> _);
    black_box(<Tc as Validate>::validate as fn(_, _) -> _);
    black_box(timeout::certify as fn(_, _) -> _);
    black_box(discard::<BTreeSet<Address>> as fn(_, _));
    black_box(discard::<Signed<TimeoutBody>> as fn(_, _));
    black_box(discard::<Qc> as fn(_, _));
    black_box(read_set as fn(_, _));
    black_box(read::<Address, Signature> as fn(_, _));
}
