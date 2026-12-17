//! Clean-room model of the node #115 cold-quorum L1 hash check closure (node/src/node.rs:1023..1030). MIT.
use l1::{Chain, L1Hash, Msg, Other, Sig};

pub struct L1Inner {
    pub pad: [u64; 5],
    pub round: u64,
}

pub struct L1 {
    pub inner: Box<L1Inner>,
}

#[repr(C)]
pub struct State {
    pub pad: [u64; 0x8a],
    pub l1: L1,
}

pub struct Quorum {
    pub sigs: Vec<Sig>,
    pub others: Vec<Other>,
    pub hash: L1Hash,
}

pub struct Computed {
    pub v1: Vec<u8>,
    pub v2: Vec<u8>,
    pub x: u64,
    pub round: u64,
    pub hash: L1Hash,
    pub h2: [u8; 32],
}

pub struct Out {
    pub v1: Vec<u8>,
    pub v2: Vec<u8>,
    pub x: u64,
    pub h2: [u8; 32],
}

#[derive(Debug)]
#[repr(u8)]
pub enum Inner {
    I0(String),
    I1(Vec<u8>),
    I2,
    I3,
    I4,
    I5,
    I6,
    I7,
    I8,
    I9,
    I10,
    I11,
    I12,
    I13,
    I14,
    I15,
    I16,
    I17,
    I18,
    I19,
    I20,
    I21,
    I22,
    I23,
    I24,
    I25,
    I26,
    I27,
    I28,
    I29,
    I30,
    I31,
    I32,
    I33,
    I34,
    I35,
    I36,
    I37,
    I38,
    I39,
    I40,
    I41,
    I42,
    I43,
    I44(u64),
    I45(Box<str>),
}

#[derive(Debug)]
pub enum Error {
    E0(String),
    E1(String),
    E2(Vec<u64>),
    E3(Inner),
    E4(u64),
    E5(u64),
    E6(u64),
    E7(u64),
    E8(u64),
    E9(u64),
    E10(u64),
    E11(u64),
    E12(u64),
    E13(u64),
    E14(u64),
    BadSig,
    E16(String),
    E17(Box<str>),
    E18,
    E19(Vec<String>),
}

#[repr(C)]
pub struct MsgIn {
    pub round: u64,
    pub hash: L1Hash,
}

#[inline(never)]
fn compute(l1: &L1) -> Computed {
    let round = l1.inner.round;
    let v1 = std::hint::black_box(vec![1u8; round as usize]);
    let v2 = std::hint::black_box(vec![2u8; round as usize]);
    Computed { v1, v2, x: round + 1, round, hash: L1Hash([round as u8; 32]), h2: [3; 32] }
}

#[inline(never)]
fn make_msg(m: &MsgIn) -> Msg {
    std::hint::black_box(Msg([m.round as u8 ^ m.hash.0[1]; 32]))
}

fn check(chain: Chain, quorum: &Quorum, msg: Msg) -> Result<(), Error> {
    if !l1::verify_sigs(chain, &quorum.sigs, msg) || !l1::verify_others(chain, &quorum.others, msg) {
        return Err(Error::BadSig);
    }
    Ok(())
}

pub fn cold_check(pool: &rayon_core::ThreadPool, quorum: &Quorum, chain: &Chain, state: &State) -> Out {
    pool.install(move || {
        let quorum = quorum;
        let chain = *chain;
        let l1 = &state.l1;
        let Computed { v1, v2, x, hash, h2, .. } = compute(l1);
        let quorum_hash = quorum.hash;
        assert_eq!(hash, quorum_hash, "cold quorum l1 hash mismatch: computed={hash:?} quorum={quorum_hash:?}");
        let msg = make_msg(&MsgIn { round: l1.inner.round, hash: quorum.hash });
        check(chain, quorum, msg).unwrap();
        std::sync::LazyLock::force(&ENV);
        Out { v1, v2, x, h2 }
    })
}

static ENV: std::sync::LazyLock<Vec<(String, String)>> = std::sync::LazyLock::new(|| std::env::vars().collect());

pub fn entry() {
    let pool = rayon_core::ThreadPoolBuilder::new().build().unwrap();
    let q: &Quorum = std::hint::black_box(unsafe { &*(8 as *const Quorum) });
    let s: &State = std::hint::black_box(unsafe { &*(16 as *const State) });
    let c = std::hint::black_box(Chain::Mainnet);
    std::hint::black_box(cold_check(&pool, q, &c, s));
    std::hint::black_box(Error::E4(1));
}
