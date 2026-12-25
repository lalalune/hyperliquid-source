//! Clean-room rebuild of node #115 FDEs 0x55d6390 and 0x55d6720 (899 B each, issue 3919): one generic
//! exchange function, instantiated for two state layouts, that registers a token. It forwards a request
//! (name = the state counter at +0xb8 formatted with Display, zero user, 100000) through the dex_registry
//! forwarder (0x55c7640 / 0x55c78a0, matched by RE-007-node115-dex-registry-request-forward, reused here),
//! inserts the returned index into the BTreeSet<u64> at +0x290, builds the String "18446744073709551615",
//! calls two direct callees (0x55c9dd0 / 0x55c8fe0, then 0x55c2db0 / 0x55c2510) and returns Ok(index).
//! Offsets, constants and call shapes are read from the target disassembly; names and types are invented (MIT).
//! The dexreg forwarder, reg_token and genesis_tok bodies are stand-ins; only add_token is compared.
#![allow(dead_code)]
use chrono::NaiveDateTime;
use support::{Ch, Engine, Req, Set, Sx};
use std::collections::BTreeSet;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub use support::L1Error;

/// The 16-byte optional at +0x80. The target loads its tag as a full i64 without range information;
/// an aggregate payload ([u64; 1]) reproduces that, a scalar Option<u64> does not (cfg neg_scalar_opt).
#[cfg(not(neg_scalar_opt))]
pub type Opt = Option<[u64; 1]>;
#[cfg(neg_scalar_opt)]
pub type Opt = Option<u64>;

#[repr(C)]
pub struct St { _p: [u8; 0x60], pub now: NaiveDateTime, _a: [u8; 0x80 - 0x6c], pub opt: Opt, pub eng: Engine, _q: [u8; 0xb8 - 0xa8], pub nidx: u64, _q2: [u8; 0x290 - 0xc0], pub toks: BTreeSet<u64>, _q3: [u8; 0x7c0 - 0x2a8], pub chs: clearinghouses::Chs, _r: [u8; 0xb9a - 0x7d8], pub flag: u8, _r2: [u8; 0x3f08 - 0xb9b], pub set: Set }
#[repr(C)]
pub struct St2 { _p: [u8; 0x60], pub now: NaiveDateTime, _a: [u8; 0x80 - 0x6c], pub opt: Opt, pub eng: Engine, _q: [u8; 0xb8 - 0xa8], pub nidx: u64, _q2: [u8; 0x290 - 0xc0], pub toks: BTreeSet<u64>, _q3: [u8; 0x1330 - 0x2a8], pub chs: clearinghouses::Chs, _r: [u8; 0x170a - 0x1348], pub flag: u8, _r2: [u8; 0x4a78 - 0x170b], pub set: Set }

pub trait Host {
    fn chs(&self) -> &clearinghouses::Chs;
    fn now(&self) -> NaiveDateTime;
    fn opt(&self) -> Opt;
    fn eng(&self) -> &Engine;
    fn set(&self) -> &Set;
    fn nidx(&self) -> u64;
    fn toks(&mut self) -> &mut BTreeSet<u64>;
    fn flag(&self) -> u8;
}
macro_rules! host {
    ($t:ty) => {
        impl Host for $t {
            #[inline(always)] fn chs(&self) -> &clearinghouses::Chs { &self.chs }
            #[inline(always)] fn now(&self) -> NaiveDateTime { self.now }
            fn opt(&self) -> Opt { self.opt }
            #[inline(always)] fn eng(&self) -> &Engine { &self.eng }
            #[inline(always)] fn set(&self) -> &Set { &self.set }
            #[inline(always)] fn nidx(&self) -> u64 { self.nidx }
            #[inline(always)] fn toks(&mut self) -> &mut BTreeSet<u64> { &mut self.toks }
            #[inline(always)] fn flag(&self) -> u8 { self.flag }
        }
    };
}
host!(St);
host!(St2);

/// Clearinghouse lookup in its own module (the panic location in the target is clearinghouses.rs:11:29).
/// The same lookup written inline (cfg alt_inline_lookup) compiles to the same bytes, so the helper is not proven.
mod clearinghouses {
    use super::{Ch, L1Error};
    pub struct Chs(pub Vec<Ch>);
    impl Chs {
        pub fn ch(&self, pdi: usize) -> &Ch {
            self.0.get(pdi).ok_or(L1Error::UnknownPdi).unwrap()
        }
    }
}

pub struct P { pub a: u64, pub b: u64, pub c: bool }

#[inline(never)]
pub fn dexreg_fwd<S: Host>(st: &mut S, who: &[u8; 20], s: Sx, r8: u64, o: Option<u64>, y: &Option<P>) -> Result<u64, L1Error> {
    #[cfg(not(neg_scalar_opt))]
    let v = match y { Some(p) => (p.a, p.b), None => (0, st.opt().ok_or(L1Error::Missing).map(|a| a[0]).unwrap_or_else(|_| 0)) };
    #[cfg(neg_scalar_opt)]
    let v = match y { Some(p) => (p.a, p.b), None => (0, st.opt().ok_or(L1Error::Missing).unwrap_or_else(|_| 0)) };
    #[cfg(not(neg_const_zero))]
    let who = if support::contains(st.set(), who) { None } else { let z = [0u8; 20]; (who[..] != z[..]).then_some(*who) };
    #[cfg(neg_const_zero)]
    let who = if support::contains(st.set(), who) { None } else { (*who != [0u8; 20]).then_some(*who) };
    let now = st.now();
    #[cfg(not(alt_inline_lookup))]
    return support::submit(st.eng(), Req { now, who, v, s, ch: st.chs().ch(0), o, r8 });
    #[cfg(alt_inline_lookup)]
    return support::submit(st.eng(), Req { now, who, v, s, ch: st.chs().0.get(0).ok_or(L1Error::UnknownPdi).unwrap(), o, r8 });
}

mod spot {
use super::*;

#[repr(C)]
pub struct Spec { pub addr: [u8; 20], pub name: String }

#[inline(never)]
pub fn reg_token<S: Host>(st: &mut S, who: &support::User, token: u64, spec: &Spec, wei: Option<u64>, z0: u64, z1: u64) -> Result<(), L1Error> {
    std::hint::black_box((st as *mut S, who, token, spec, wei, z0, z1));
    assert!(std::hint::black_box(token) != 77);
    if std::hint::black_box(token) == 7 { Err(L1Error::Missing) } else { Ok(()) }
}

#[inline(never)]
pub fn genesis_tok<S: Host>(st: &mut S, flag: u8, token: u64, supply: &str, n: u32) -> Result<(), L1Error> {
    std::hint::black_box((st as *mut S, flag, token, supply, n));
    assert!(std::hint::black_box(token) != 99);
    if std::hint::black_box(token) == 9 { Err(L1Error::UnknownPdi) } else { Ok(()) }
}

pub fn zero_addr() -> [u8; 20] { [0u8; 20] }
pub fn no_pair() -> Option<P> { None }

pub use support::sys_addr;

#[inline(never)]
pub fn add_token<S: Host>(st: &mut S) -> Result<u64, L1Error> {
    // The name is formatted inside the argument list: the call's result slot is then live during the
    // format call and cannot share its stack slot (cfg neg_format_stmt formats in a statement before).
    #[cfg(not(neg_format_stmt))]
    let token = dexreg_fwd(st, &support::zero_addr(), Sx { name: format!("{}", st.nidx()), a: 0, b: 5 }, 100_000, None, &no_pair())?;
    #[cfg(neg_format_stmt)]
    let name = format!("{}", st.nidx());
    #[cfg(neg_format_stmt)]
    let token = dexreg_fwd(st, &support::zero_addr(), Sx { name, a: 0, b: 5 }, 100_000, None, &no_pair())?;
    st.toks().insert(token);
    // The big-endian index is taken before the supply string is built (cfg neg_late_be: after it).
    #[cfg(not(neg_late_be))]
    let be = token.to_be_bytes();
    let supply = u64::MAX.to_string();
    #[cfg(neg_late_be)]
    let be = token.to_be_bytes();
    // The name is cloned before the address is built (cfg neg_addr_first: address first).
    #[cfg(not(neg_addr_first))]
    reg_token(st, &support::User::zero(), token, &Spec { name: supply.clone(), addr: sys_addr(be) }, Some(8), 0, 0)?;
    #[cfg(neg_addr_first)]
    reg_token(st, &support::User::zero(), token, &Spec { addr: sys_addr(be), name: supply.clone() }, Some(8), 0, 0)?;
    genesis_tok(st, st.flag(), token, &supply, 1)?;
    Ok(token)
}

#[inline(never)]
pub fn other_user<S: Host>(st: &mut S) {
    use std::hint::black_box as bb;
    let spec = Spec { addr: bb([3u8; 20]), name: String::from("x") };
    let _ = bb(reg_token(st, &bb(support::User([1u8; 20])), bb(3), &spec, bb(Some(4)), bb(5), bb(6)));
    let _ = bb(genesis_tok(st, bb(2), bb(3), bb("y"), bb(4)));
    st.toks().insert(bb(11));
    st.toks().insert(bb(12));
}

}
use spot::*;

fn main() {
    let w = std::hint::black_box([1u8; 20]);
    let y = std::hint::black_box(None::<P>);
    let s1: &mut St = std::hint::black_box(None::<&mut St>).unwrap();
    let sx = Sx { name: String::new(), a: 1, b: 2 };
    let _ = std::hint::black_box(dexreg_fwd(s1, &w, sx, std::hint::black_box(1), std::hint::black_box(Some(2)), &y));
    let s2: &mut St2 = std::hint::black_box(None::<&mut St2>).unwrap();
    let sx = Sx { name: String::new(), a: 1, b: 2 };
    let _ = std::hint::black_box(dexreg_fwd(s2, &w, sx, std::hint::black_box(1), std::hint::black_box(Some(2)), &y));
    let s1: &mut St = std::hint::black_box(None::<&mut St>).unwrap();
    let _ = std::hint::black_box(add_token(s1));
    std::hint::black_box(add_token::<St> as fn(&mut St) -> Result<u64, L1Error>);
    std::hint::black_box(add_token::<St2> as fn(&mut St2) -> Result<u64, L1Error>);
    let s2: &mut St2 = std::hint::black_box(None::<&mut St2>).unwrap();
    let _ = std::hint::black_box(add_token(s2));
    let s1: &mut St = std::hint::black_box(None::<&mut St>).unwrap();
    other_user(s1);
    let s2: &mut St2 = std::hint::black_box(None::<&mut St2>).unwrap();
    other_user(s2);
}
