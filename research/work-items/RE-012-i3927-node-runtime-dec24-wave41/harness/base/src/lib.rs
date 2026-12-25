//! Layout stand-ins. Names are descriptive.
use std::sync::Arc;

/// 72 bytes, 46 variants; the tag value 46 is free and marks `Ok`.
#[allow(dead_code)]
#[repr(align(8))]
pub enum Error {
    Detail([u8; 7], [u64; 8]),
    E1,
    E2,
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    E9,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    E16(String, String),
    E17,
    E18,
    E19(String),
    E20,
    Empty,
    E22,
    E23,
    E24,
    E25,
    E26,
    E27,
    E28,
    E29,
    E30,
    E31,
    E32(String),
    E33,
    E34,
    E35,
    E36,
    E37,
    E38,
    E39,
    E40,
    E41,
    E42,
    E43,
    E44,
    E45,
}

#[derive(PartialEq, Clone, Copy)]
#[repr(transparent)]
pub struct Kind(pub u64);

#[derive(Clone, Copy, PartialEq, PartialOrd, Debug, Default)]
#[repr(transparent)]
pub struct Round(pub u64);
#[derive(Clone, Copy, PartialEq, PartialOrd, Debug, Default)]
#[repr(transparent)]
pub struct CommittedRound(pub Round);

impl PartialEq<Round> for CommittedRound { fn eq(&self, other: &Round) -> bool { self.0 == *other } }
impl PartialOrd<Round> for CommittedRound { fn partial_cmp(&self, other: &Round) -> Option<std::cmp::Ordering> { self.0.partial_cmp(other) } }

#[repr(C)]
pub struct Header { a: [u64; 2], pub round: Round }

#[repr(C)]
pub struct Block { parents: Vec<[u64; 4]>, body: Body }

/// The part of a block that owns more data. Its release code is a stand-in.
pub enum Body { Long(Long), Short(Short) }
#[repr(C)]
pub struct Long { list: std::mem::ManuallyDrop<Option<Vec<u64>>>, a: [u64; 12], header: Header, tail: [u64; 86] }
#[repr(C)]
pub struct Short { a: [u64; 4], header: Header }
const _: () = assert!(std::mem::size_of::<Block>() == 0x358);

impl Drop for Body {
    #[inline(never)]
    fn drop(&mut self) {
        eprintln!("{}", self as *const Self as usize);
    }
}

impl Block {
    #[inline]
    pub fn header(&self) -> &Header {
        match &self.body { Body::Long(x) => &x.header, Body::Short(x) => &x.header }
    }
    #[inline]
    fn version(&self) -> u8 { match &self.body { Body::Long(_) => 0, Body::Short(_) => 1 } }
    pub fn round(&self) -> Round {
        match (self.version(), &self.body) { (0, Body::Long(x)) => x.header.round, (1, Body::Short(x)) => x.header.round, _ => unreachable!() }
    }
}

pub type Attachments = Vec<(u64, u64, u64, u64, Arc<Vec<u8>>)>;

/// A signed block as it arrives.
pub struct Signed {
    pub block: Arc<Block>,
    pub attachments: Arc<Attachments>,
}

/// The same two owners after the checks.
pub struct Verified {
    pub block: Arc<Block>,
    pub attachments: Arc<Attachments>,
}

/// What the stream passes on. The other sender 0x5a35480 stores a zero word and one `Arc`.
pub enum Event {
    Block(Verified),
    State(Arc<Vec<[u64; 3]>>),
}

pub struct Keys(#[allow(dead_code)] [u64; 8]);

pub mod lu;
pub mod time;

impl std::fmt::Display for Error {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", if let Error::Detail(_, x) = self { x[0] } else { 0 })
    }
}
impl std::fmt::Debug for Error { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("e") } }


/// The locked state as far as this function uses it.
#[repr(C)]
pub struct State { keys: [u64; 4], done: Round, a: [u64; 7], applied: Round, b: [u64; 4], fraction: f64 }

impl State {
    #[inline]
    pub fn lower_fraction(&mut self, fraction: f64) {
        if self.fraction > fraction && fraction.is_finite() {
            self.fraction = fraction;
        }
    }

    /// The limit that `round` is not below, if there is one. The first line never panics. It stands for whatever keeps
    /// this a function of its own crate, which the order of the two loads in the node requires.
    pub fn over(&self, round: &CommittedRound) -> Option<Round> {
        if self.a[0] != 3 && self.a[0] == 3 {
            panic!("state")
        }
        let done = plus(self.done, 2000);
        let round = *round;
        let limit = larger(done, next(plus(self.applied, 200)));
        if round >= limit { Some(limit) } else { None }
    }

    pub fn keys(&self) -> &Keys {
        unsafe { &*(self as *const _ as *const Keys) }
    }
}

#[inline]
fn plus(round: Round, n: u64) -> Round {
    let (sum, over) = round.0.overflowing_add(n);
    Round(if over { round.0.saturating_add(n) } else { sum })
}

#[inline]
pub fn next(round: Round) -> Round {
    Round(round.0.saturating_add(1))
}

fn larger(a: Round, b: Round) -> Round {
    if b >= a { b } else { a }
}
