//! Clean-room rebuild of node #115 FDEs 0x2c54de0 / 0x55c78a0 (state with clearinghouses at +0x7c0) and
//! 0x55c7640 (state at +0x1330): one generic l1/dex_registry function, 602 B each (issue 3920), that
//! assembles a request record and forwards it to a callee in another crate.
//! Offsets, constants and call shapes are read from the target disassembly; names and types are invented (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use chrono::NaiveDateTime;
use support::{Ch, Engine, Out, Req, Set, Sx};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 0x70-byte error enum: 0x10a = missing optional value (built eagerly and dropped), 0x156 = unknown perp dex index.
/// The unused variants only give it out-of-line drop glue and the Ok niche 0x1a2.
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u64; 13]) = 0,
    Small(u16, u32) = 1,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    S3(String) = 0x100,
    Missing = 0x10a,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}

/// The 16-byte optional at +0x80. The target loads its tag as a full i64 without range information;
/// an aggregate payload ([u64; 1]) reproduces that, a scalar Option<u64> does not (cfg neg_scalar_opt).
#[cfg(not(neg_scalar_opt))]
pub type Opt = Option<[u64; 1]>;
#[cfg(neg_scalar_opt)]
pub type Opt = Option<u64>;

#[repr(C)]
pub struct St { _p: [u8; 0x60], pub now: NaiveDateTime, _a: [u8; 0x80 - 0x6c], pub opt: Opt, pub eng: Engine, _q: [u8; 0x7c0 - 0xa8], pub chs: clearinghouses::Chs, _r: [u8; 0x3f08 - 0x7d8], pub set: Set }
#[repr(C)]
pub struct St2 { _p: [u8; 0x60], pub now: NaiveDateTime, _a: [u8; 0x80 - 0x6c], pub opt: Opt, pub eng: Engine, _q: [u8; 0x1330 - 0xa8], pub chs: clearinghouses::Chs, _r: [u8; 0x4a78 - 0x1348], pub set: Set }

pub trait Host {
    fn chs(&self) -> &clearinghouses::Chs;
    fn now(&self) -> NaiveDateTime;
    fn opt(&self) -> Opt;
    fn eng(&self) -> &Engine;
    fn set(&self) -> &Set;
}
macro_rules! host {
    ($t:ty) => {
        impl Host for $t {
            #[inline(always)] fn chs(&self) -> &clearinghouses::Chs { &self.chs }
            #[inline(always)] fn now(&self) -> NaiveDateTime { self.now }
            fn opt(&self) -> Opt { self.opt }
            #[inline(always)] fn eng(&self) -> &Engine { &self.eng }
            #[inline(always)] fn set(&self) -> &Set { &self.set }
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
pub fn dexreg_fwd<S: Host>(st: &mut S, who: &[u8; 20], s: Sx, r8: u64, r9: u64, a7: u64, y: &Option<P>) -> Out {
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
    return support::submit(st.eng(), Req { now, who, v, s, ch: st.chs().ch(0), r9, a7, r8 });
    #[cfg(alt_inline_lookup)]
    return support::submit(st.eng(), Req { now, who, v, s, ch: st.chs().0.get(0).ok_or(L1Error::UnknownPdi).unwrap(), r9, a7, r8 });
}

fn main() {
    let w = std::hint::black_box([1u8; 20]);
    let y = std::hint::black_box(None::<P>);
    let s1: &mut St = std::hint::black_box(None::<&mut St>).unwrap();
    let sx = Sx { name: String::new(), x: 1 };
    let _ = std::hint::black_box(dexreg_fwd(s1, &w, sx, std::hint::black_box(1), std::hint::black_box(2), std::hint::black_box(3), &y));
    let s2: &mut St2 = std::hint::black_box(None::<&mut St2>).unwrap();
    let sx = Sx { name: String::new(), x: 1 };
    let _ = std::hint::black_box(dexreg_fwd(s2, &w, sx, std::hint::black_box(1), std::hint::black_box(2), std::hint::black_box(3), &y));
}
