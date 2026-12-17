//! Clean-room rebuild of node 115 FDE 0x38b4a40 (421 B, issue 3920): an l1/dex_registry step that takes a clearinghouse
//! slot by value (either a new boxed perp dex + clearinghouse pair, 0x710 B, or an existing index with a registry
//! reference), resolves the clearinghouse (existing: clearinghouse and perp dex lookups, Err 0x156 unwrap each), rejects
//! a value of i64::MIN at clearinghouse +0x378 with Err 0x156 (dropping a new slot: perp dex drop, clearinghouse drop,
//! sized free), else stores the argument at +0x448, sets the flag at +0x469 and returns the slot. Offsets, constants and
//! call shapes are read from the target disassembly; names and types are invented (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use support::L1Error;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type Dynb = Box<dyn std::any::Any>;
/// Clearinghouse (0x510 B) and perp dex (0x200 B) stand-ins. Their drop glue can unwind (boxed trait objects), as the
/// cleanup pads after the target perp dex drop show.
#[repr(C)]
pub struct Ch { pub a: Vec<String>, pub b: Dynb, pub c: Vec<Vec<u64>>, pub d: String, _p0: [u8; 0x378 - 0x58], pub f378: i64, _p1: [u8; 0x448 - 0x380], pub f448: u64, _p2: [u8; 0x469 - 0x450], pub f469: bool, _p3: [u8; 0x510 - 0x46a] }
#[repr(C)]
pub struct Pd { pub a: Vec<String>, pub b: Dynb, pub c: Vec<Vec<u64>>, pub d: String, _p: [u8; 0x200 - 0x58] }
#[repr(C)]
pub struct NewCh { pub pd: Pd, pub ch: Ch }
pub struct Pds { pub v: Vec<Pd> }
pub struct Chs { pub v: Vec<Ch> }
pub struct Reg<'a> { pub pds: &'a Pds, pub chs: &'a mut Chs }
/// The u32 field puts the Existing tag compare on a DWORD (cmp dword ptr [rsi], 1).
pub enum Slot<'a> { New(Box<NewCh>), Existing { pdi: usize, reg: &'a mut Reg<'a>, x: u32 } }
#[inline(never)]
pub fn dexreg_slot_set<'a>(mut slot: Slot<'a>, v: u64) -> Result<Slot<'a>, L1Error> {
    #[cfg(not(neg_per_arm_check))]
    let ch: &mut Ch = match &mut slot {
        Slot::Existing { pdi, reg, .. } => {
            let ch = reg.chs.v.get_mut(*pdi).ok_or(L1Error::UnknownPdi).unwrap();
            let _pd = reg.pds.v.get(*pdi).ok_or(L1Error::UnknownPdi).unwrap();
            ch
        }
        Slot::New(b) => &mut b.ch,
    };
    // One check after the match; LLVM threads it into both arms. cfg neg_checked_neg: checked_neg().is_none(), whose
    // unlikely hint keeps the slot drop out of line. cfg neg_per_arm_check: a separate check inside each arm.
    #[cfg(not(any(neg_checked_neg, neg_per_arm_check)))]
    if ch.f378 == i64::MIN {
        return Err(L1Error::UnknownPdi);
    }
    #[cfg(neg_checked_neg)]
    if ch.f378.checked_neg().is_none() {
        return Err(L1Error::UnknownPdi);
    }
    #[cfg(neg_per_arm_check)]
    let ch: &mut Ch = match &mut slot {
        Slot::Existing { pdi, reg, .. } => {
            let ch = reg.chs.v.get_mut(*pdi).ok_or(L1Error::UnknownPdi).unwrap();
            let _pd = reg.pds.v.get(*pdi).ok_or(L1Error::UnknownPdi).unwrap();
            if ch.f378 == i64::MIN {
                return Err(L1Error::UnknownPdi);
            }
            ch
        }
        Slot::New(b) => {
            if b.ch.f378 == i64::MIN {
                return Err(L1Error::UnknownPdi);
            }
            &mut b.ch
        }
    };
    ch.f448 = v;
    ch.f469 = true;
    Ok(slot)
}
/// Other users of the perp dex and clearinghouse drop glue in the same codegen unit, so that glue is not inlined as a
/// last call (the target calls both drops out of line, 0x38f9d40 / 0x38fb820). cfg neg_single_drop_user: no other users.
#[cfg(not(neg_single_drop_user))]
#[inline(never)]
pub fn retire_pd(p: Pd) { std::hint::black_box(&p); }
#[cfg(not(neg_single_drop_user))]
#[inline(never)]
pub fn retire_ch(c: Ch) { std::hint::black_box(&c); }
fn main() {
    #[cfg(not(neg_single_drop_user))]
    {
        let a: fn(Pd) = std::hint::black_box(retire_pd);
        a(std::hint::black_box(None::<Pd>).unwrap());
        let b: fn(Ch) = std::hint::black_box(retire_ch);
        b(std::hint::black_box(None::<Ch>).unwrap());
    }
    let s: Slot = std::hint::black_box(None::<Slot>).unwrap();
    let f: fn(Slot, u64) -> Result<Slot, L1Error> = std::hint::black_box(dexreg_slot_set);
    std::mem::forget(std::hint::black_box(f(s, 3)));
}
