//! Clean-room rebuild of node 115 FDE 0x29debe0 (509 B, issue 3920): an l1/dex_registry helper that asks a
//! GOT callee for an integer price of an address (clearinghouse 0, state +0x80, state +0x670 as context),
//! returns None on 0, else scales it by 1e-6, asks a second GOT callee for the address's time and returns
//! Some((price, max(timestamp_millis, 0) as u64, who)).
//! Offsets, constants and call shapes are read from the target disassembly; names and types are invented (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use chrono::{DateTime, Utc};
use support::{Ch, Cx, Px, Req3};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 0x70-byte error enum: 0x156 = unknown perp dex index (built eagerly by ok_or and dropped on success).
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

/// State layout as far as this function reads it: +0x80 (16-byte optional), +0x670 (context), +0x1330 clearinghouses.
#[repr(C)]
pub struct St2 { _p: [u8; 0x80], pub opt: Option<[u64; 1]>, _q: [u8; 0x670 - 0x90], pub px: Px, _r: [u8; 0x1330 - 0x688], pub chs: clearinghouses::Chs }

/// Clearinghouse lookup in its own module (the panic location in the target is clearinghouses.rs:11:29).
mod clearinghouses {
    use super::{Ch, L1Error};
    pub struct Chs(pub Vec<Ch>);
    impl Chs {
        pub fn ch(&self, pdi: usize) -> &Ch {
            self.0.get(pdi).ok_or(L1Error::UnknownPdi).unwrap()
        }
    }
}

pub struct Rec { pub px: f64, pub ms: u64, pub who: [u8; 20] }

/// Address reference. The target copies the address afresh for each callee, which MIR GVN only allows when
/// the reference is not a shared reference to a Freeze type; a mutable reference reproduces that.
/// cfg neg_shared_addr uses a shared reference: GVN then merges both copies into one local (510 B).
#[cfg(not(neg_shared_addr))]
pub type Ctx<'a> = (&'a mut [u8; 20], &'a St2);
#[cfg(neg_shared_addr)]
pub type Ctx<'a> = (&'a [u8; 20], &'a St2);

#[inline(never)]
pub fn dexreg_pxtime(c: &mut &mut Ctx<'_>, who: &[u8; 20], cx: &Cx) -> Option<Rec> {
    #[cfg(not(neg_shared_addr))]
    let addr = &mut *c.0;
    #[cfg(neg_shared_addr)]
    let addr = c.0;
    let st = c.1;
    let n = support::query(cx, *addr, Req3 { ch: st.chs.ch(0), opt: &st.opt, px: &st.px });
    if n == 0 {
        return None;
    }
    let px = n as i64 as f64 / 1_000_000.0;
    // cfg neg_naive_and_utc: t.and_utc() leaves the time result slot without lifetime markers (515 B frame).
    #[cfg(not(neg_naive_and_utc))]
    let ms = DateTime::<Utc>::from_naive_utc_and_offset(support::time(cx, *addr), Utc).timestamp_millis().max(0) as u64;
    #[cfg(neg_naive_and_utc)]
    let ms = { let t: chrono::NaiveDateTime = support::time(cx, *addr); t.and_utc().timestamp_millis().max(0) as u64 };
    Some(Rec { px, ms, who: *who })
}

fn main() {
    let mut w = std::hint::black_box([1u8; 20]);
    let s: &St2 = std::hint::black_box(None::<&St2>).unwrap();
    let cx: &Cx = std::hint::black_box(None::<&Cx>).unwrap();
    let who = w;
    let mut p: Ctx<'_> = (&mut w, s);
    let f: fn(&mut &mut Ctx<'_>, &[u8; 20], &Cx) -> Option<Rec> = std::hint::black_box(dexreg_pxtime);
    let _ = std::hint::black_box(f(&mut &mut p, &who, cx));
}
