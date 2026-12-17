//! Clean-room rebuild of node #115 FDEs 0x2bf2c70 / 0x54cf5d0 (state with clearinghouses at +0x7c0) and
//! 0x54cf830 (state at +0x1330): one generic l1/dex_registry time gate, 594 B each (issue 3920).
//! Offsets, constants and call shapes are read from the target disassembly; names are invented (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use chrono::{NaiveDateTime, TimeDelta};

#[cfg(not(local_helper))]
use support::saturating_add;

/// Negative control: the same helper defined in the calling crate.
#[cfg(local_helper)]
fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

/// 0x70-byte error enum; 0x156 = unknown perp dex index, 0x7d = gate not yet open.
/// The unused variants only give it the drop glue (call 0x44e0810) and the Ok niche 0x1a2.
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    TooSoon = 0x7d,
    S3(String) = 0x100,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}

/// Network kind byte (+0xb9a / +0x170a). Kinds 1 and 2 use 300 s, all others 3600 s.
#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Kind { K0 = 0, K1 = 1, K2 = 2, K3 = 3, K4 = 4 }

/// Clearinghouse (0x510 B): +0x378 i64 (i64::MIN skips the gate), +0x450 last update time.
#[repr(C)]
pub struct Ch { _p0: [u8; 0x378], pub f378: i64, _p1: [u8; 0x450 - 0x380], pub last: NaiveDateTime, _p2: [u8; 0x510 - 0x45c] }
#[repr(C)]
pub struct St { _p: [u8; 0x60], pub now: NaiveDateTime, _q: [u8; 0x7c0 - 0x6c], pub chs: Vec<Ch>, _r: [u8; 0xb9a - 0x7d8], pub kind: Kind }
#[repr(C)]
pub struct St2 { _p: [u8; 0x60], pub now: NaiveDateTime, _q: [u8; 0x1330 - 0x6c], pub chs: Vec<Ch>, _r: [u8; 0x170a - 0x1348], pub kind: Kind }

pub trait Host { fn chs(&self) -> &Vec<Ch>; fn now(&self) -> NaiveDateTime; fn kind(&self) -> Kind; }
impl Host for St {
    #[inline(always)] fn chs(&self) -> &Vec<Ch> { &self.chs }
    #[inline(always)] fn now(&self) -> NaiveDateTime { self.now }
    #[inline(always)] fn kind(&self) -> Kind { self.kind }
}
impl Host for St2 {
    #[inline(always)] fn chs(&self) -> &Vec<Ch> { &self.chs }
    #[inline(always)] fn now(&self) -> NaiveDateTime { self.now }
    #[inline(always)] fn kind(&self) -> Kind { self.kind }
}

/// Stand-in for the follow-up callee (#115 0x2bee760, direct call).
#[inline(never)]
pub fn dexreg_after<S: Host>(st: &mut S, asset: u64) { std::hint::black_box((st as *mut S, asset)); }

#[inline(never)]
pub fn dexreg_tgate<S: Host>(st: &mut S, asset: u64) -> Result<(), L1Error> {
    let ch = st.chs().get((asset / 10000) as usize).ok_or(L1Error::UnknownPdi).unwrap();
    if 0i64.checked_sub(ch.f378).is_some() {
        let secs = if matches!(st.kind(), Kind::K1 | Kind::K2) { 300.0 } else { 3600.0 };
        let last = ch.last;
        let d = support::duration_from_secs_f64(secs);
        let td = TimeDelta::nanoseconds(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
        #[cfg(not(any(shape_now_lt, shape_now_first)))]
        let late = saturating_add(&last, td) > st.now();
        // Negative shapes: the same comparison written with the operands swapped, or now read first.
        #[cfg(shape_now_lt)]
        let late = st.now() < saturating_add(&last, td);
        #[cfg(shape_now_first)]
        let late = {
            let now = st.now();
            saturating_add(&last, td) > now
        };
        if late {
            return Err(L1Error::TooSoon);
        }
    }
    dexreg_after(st, asset);
    Ok(())
}

fn main() {
    let s1: &mut St = std::hint::black_box(None::<&mut St>).unwrap();
    let _ = std::hint::black_box(dexreg_tgate(s1, std::hint::black_box(5)));
    let s2: &mut St2 = std::hint::black_box(None::<&mut St2>).unwrap();
    let _ = std::hint::black_box(dexreg_tgate(s2, std::hint::black_box(5)));
}
