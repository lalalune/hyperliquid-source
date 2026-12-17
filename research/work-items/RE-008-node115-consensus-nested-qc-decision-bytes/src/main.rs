use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hardfork {
    pub version: u64,
    pub round: u64,
}

impl fmt::Display for Hardfork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.version, self.round)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Sig {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub v: u64,
}

#[derive(PartialEq)]
pub struct Qc {
    pub hardfork: Hardfork,
    pub round: u64,
    pub parent_round: u64,
    pub grandparent_round: u64,
    pub block_hash: [u8; 32],
    pub sigs: L1Map<[u8; 20], Sig>,
}

pub enum L1Map<K, V> {
    BTree(BTreeMap<K, V>),
    Vec(VecDeque<(K, V)>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn new() -> Self {
        L1Map::Vec(VecDeque::new())
    }
    pub fn len(&self) -> usize {
        match self {
            L1Map::BTree(m) => m.len(),
            L1Map::Vec(v) => v.len(),
        }
    }
    pub fn iter(&self) -> Box<dyn Iterator<Item = (&K, &V)> + '_> {
        match self {
            L1Map::BTree(m) => Box::new(m.iter()),
            L1Map::Vec(v) => Box::new(v.iter().map(|(k, v)| (k, v))),
        }
    }
}

impl<K: Ord + PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
    #[inline(never)]
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (L1Map::Vec(a), L1Map::Vec(b)) => a == b,
            _ => self.len() == other.len() && self.iter().eq(other.iter()),
        }
    }
}

impl fmt::Display for Qc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [block_hash: {:?}] [round: {}]", self.hardfork, self.block_hash, self.round)
    }
}

#[repr(C)]
pub struct Ctx {
    pub pad: [u64; 9],
    pub cache: std::sync::atomic::AtomicU64,
    pub hardfork: Hardfork,
}

impl Ctx {
    pub fn hardfork(&self) -> Hardfork {
        self.hardfork
    }
}

pub enum QcError {
    HardforkMismatch { observed: Hardfork, current: Hardfork },
    V01 { hash: [u8; 32], round: u64, a: u64, b: u64, c: u64 },
    V02(u8),
    V03,
    V04,
    Behind,
    NotGenesis,
    V07,
    V08,
    V09,
    V0a,
    V0b,
    V0c,
    V0d,
    V0e,
    V0f,
    BadSigner(String, String),
    V11,
    V12,
    BadA { msg: String, n: u64 },
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V1a,
    V1b,
    V1c,
    V1d,
    V1e,
    V1f,
    BadB { msg: String, n: u32 },
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V2a,
    V2b,
    V2c,
    OutOfOrder { round: u64, parent: u64, grandparent: u64 },
}

impl Qc {
    pub fn genesis(hardfork: Hardfork) -> Qc {
        Qc { hardfork, round: hardfork.round, parent_round: hardfork.round, grandparent_round: hardfork.round,
             block_hash: [0; 32], sigs: L1Map::new() }
    }

    #[inline(never)]
    pub fn verify(&self, ctx: &Ctx) -> Result<(), QcError> {
        black_box((self, ctx));
        black_box(Ok(()))
    }

    #[inline(never)]
    pub fn check(&self, ctx: &Ctx) -> Result<(), QcError> {
        if self.hardfork != ctx.hardfork {
            let err = Err(QcError::HardforkMismatch { observed: self.hardfork, current: ctx.hardfork });
            if self.hardfork.version > ctx.hardfork.version {
                if self.verify(ctx).is_ok() {
                    panic!("observed qc for newer hardfork, crashing. current={}, observed={}, qc={self}", ctx.hardfork(), self.hardfork);
                }
            }
            return err;
        }
        let start = self.hardfork.round;
        if self.round < start {
            return Err(QcError::Behind);
        }
        if self.round == start {
            return if *self == Qc::genesis(self.hardfork) { Ok(()) } else { Err(QcError::NotGenesis) };
        }
        if !(self.parent_round < self.round && start <= self.grandparent_round && self.grandparent_round <= self.parent_round) {
            return Err(QcError::OutOfOrder { round: self.round, parent: self.parent_round, grandparent: self.grandparent_round });
        }
        self.verify(ctx)
    }
}

fn main() {
    if std::env::args().count() > 1 {
        let e = QcError::V01 { hash: [0xaa; 32], round: 1, a: 2, b: 3, c: 4 };
        let p = &e as *const QcError as *const u8;
        let b: Vec<u8> = (0..std::mem::size_of::<QcError>()).map(|i| unsafe { *p.add(i) }).collect();
        println!("{} {:02x?}", b.len(), b);
        return;
    }
    let f: fn(&Qc, &Ctx) -> Result<(), QcError> = Qc::check;
    let f = black_box(f);
    let q = Qc::genesis(Hardfork { version: 1, round: 2 });
    let c = Ctx { pad: [0; 9], cache: std::sync::atomic::AtomicU64::new(0), hardfork: Hardfork { version: 1, round: 2 } };
    black_box(f(&q, &c).is_ok());
}
