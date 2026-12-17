#![allow(dead_code)]
use rmp::{encode::ValueWriteError, Marker};
use rmp_serde::encode::Error;
use std::collections::{BTreeMap, VecDeque};
// Opaque 104-byte entries. Only stride and iterator setup are observed.
type K = [u64; 4];
type V = [u64; 9];
enum Deposit {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
struct Pairs<'a>(Items<'a>);
enum Items<'a> {
    Flat(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}
// Storage extents between observed offsets include any unknown padding.
#[repr(C)]
pub struct State {
    r: [u64; 3],
    eth: [u64; 9],
    dvp: [u64; 4],
    ws: [u64; 7],
    wv: [u64; 7],
    vs: [u64; 7],
    vv: [u64; 7],
    finished: Deposit,
    dvs: [u64; 4],
    wd: [u64; 4],
    dvpd: std::cell::Cell<f64>,
    bal: u64,
    pruned: u64,
    lfd: [u8; 12],
    oaw: u32,
}
#[repr(C)]
struct W {
    prefix: [u8; 11],
    mode: bool,
}
type R = Result<(), Error>;
type Header = Result<Marker, ValueWriteError>;
// Keep each external boundary visible as a separately relocatable call.
macro_rules! op {
    ($name:ident, $out:ty, $($arg:ident: $ty:ty),+) => {
        #[inline(never)]
        fn $name($($arg: $ty),+) -> $out {
            unsafe extern "Rust" {
                #[link_name = stringify!($name)]
                safe fn external($($arg: $ty),+) -> $out;
            }
            external($($arg),+)
        }
    };
}

op!(map, Header, w: &mut W, n: u32);
op!(array, Header, w: &mut W, n: u32);
op!(key, Result<(), ValueWriteError>, w: &mut W, k: &str);
op!(eth, R, m: &[u64; 9], w: &mut W);
op!(pairs, R, w: &mut W, m: &Pairs);
op!(dvp, R, w: &mut W, m: &[u64; 4]);
#[cfg(feature = "direct-float")]
op!(dvpd, Result<(), ValueWriteError>, w: &mut W, n: f64);
#[cfg(not(feature = "direct-float"))]
op!(dvpd, R, w: &mut W, n: f64);
op!(dvs, R, m: &[u64; 4], w: &mut W);
op!(lfd, R, w: &mut W, m: &[u8; 12]);
op!(ws, R, w: &mut W, m: &[u64; 7]);
op!(wv, R, w: &mut W, m: &[u64; 7]);
op!(wd, R, w: &mut W, m: &[u64; 4]);
op!(vs, R, w: &mut W, m: &[u64; 7]);
op!(vv, R, w: &mut W, m: &[u64; 7]);
op!(balance, R, w: &mut W, k: &str, n: u64);
#[cfg(feature = "general-pruned")]
op!(pruned, R, w: &mut W, k: &str, n: u64);
#[cfg(not(feature = "general-pruned"))]
op!(pruned, R, w: &mut W, n: u64);
op!(oaw, R, w: &mut W, k: &str, n: u32);
op!(role, R, w: &mut W, m: &[u64; 3]);
// Lengths and names also reach the general writers dynamically.
#[no_mangle]
fn general(w: &mut W, n: u32, k: &str) -> R {
    map(w, n)?;
    array(w, n)?;
    balance(w, k, n as u64)?;
    #[cfg(feature = "general-pruned")]
    pruned(w, k, n as u64)?;
    oaw(w, k, n)
}
use bridge::serialize::*;
#[inline]
fn emit(w: &mut W, m: &Deposit) -> R {
    let it = match m {
        Deposit::Flat(q) => Items::Flat(q.iter()),
        Deposit::Tree(t) => Items::Tree(t.iter()),
    };
    pairs(w, &Pairs(it))
}
impl StateWriter for W {
    type State = State;
    type Marker = Marker;
    type WriteError = ValueWriteError;
    type Error = Error;
    fn named(&self) -> bool {
        self.mode
    }
    fn map(&mut self, count: u32) -> Header {
        map(self, count)
    }
    fn array(&mut self, count: u32) -> Header {
        array(self, count)
    }
    fn key(&mut self, k: &'static str) -> Result<(), ValueWriteError> {
        key(self, k)
    }
    fn value(&mut self, s: &State, field: StateField) -> R {
        use StateField::*;
        let w = self;
        match field {
            EthIdToDepositVotes => eth(&s.eth, w),
            FinishedDepositsData => emit(w, &s.finished),
            Dvp => dvp(w, &s.dvp),
            #[cfg(feature = "direct-float")]
            Dvpd => {
                dvpd(w, s.dvpd.get())?;
                Ok(())
            }
            #[cfg(not(feature = "direct-float"))]
            Dvpd => dvpd(w, s.dvpd.get()),
            Dvs => dvs(&s.dvs, w),
            Lfd => lfd(w, &s.lfd),
            WithdrawalSignatures => ws(w, &s.ws),
            WithdrawalFinalizedVotes => wv(w, &s.wv),
            FinishedWithdrawalToTime => wd(w, &s.wd),
            ValidatorSetSignatures => vs(w, &s.vs),
            ValidatorSetFinalizedVotes => vv(w, &s.vv),
            Balance => balance(w, field.name(), s.bal),
            #[cfg(feature = "general-pruned")]
            LastPrunedDepositBlockNumber => pruned(w, field.name(), s.pruned),
            #[cfg(not(feature = "general-pruned"))]
            LastPrunedDepositBlockNumber => pruned(w, s.pruned),
            Oaw => oaw(w, field.name(), s.oaw),
            Role => role(w, &s.r),
        }
    }
}
#[no_mangle]
fn state(s: &State, w: &mut W) -> R {
    serialize_state(s, w)
}
