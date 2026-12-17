//! Clean-room rebuild of node 115 FDE 0x38b4700 (824 B, issue 3920): an l1/dex_registry step that takes a clearinghouse
//! slot by value (new: boxed perp dex + clearinghouse pair with a registry reference; existing: index + registry reference,
//! clearinghouse and perp dex lookups with Err 0x156 unwraps), passes an owned argument and clearinghouse +0x58 to a
//! GOT callee returning a 0x40-byte value or an error, passes the clearinghouse and that value to a second GOT callee,
//! and returns the slot; on either error the error is returned and a new slot is dropped (perp dex drop, clearinghouse
//! drop, sized free 0x710). Sibling of RE-007-node115-dex-registry-slot-set. Offsets, constants and call shapes are read
//! from the target disassembly; names and types are invented (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use support::Ch;
use support::L1Error;
use support::NewCh;
use support::Pd;
use support::Reg;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// 24-byte slot with an explicit qword tag (cmp r14, 1). The new variant also carries the registry reference, so the
/// niche layout is not smaller and the box stays at +8. cfg neg_niche_slot: New(Box<NewCh>) only, which gives a
/// 16-byte niche layout.
#[cfg(not(neg_niche_slot))]
pub enum Slot<'a> { New { b: Box<NewCh>, reg: &'a mut Reg<'a> }, Existing { pdi: usize, reg: &'a mut Reg<'a> } }
#[cfg(neg_niche_slot)]
pub enum Slot<'a> { New { b: Box<NewCh> }, Existing { pdi: usize, reg: &'a mut Reg<'a> } }
#[inline(never)]
pub fn dexreg_slot_apply<'a>(mut slot: Slot<'a>, arg: support::Arg) -> Result<Slot<'a>, L1Error> {
    let ch: &mut Ch = match &mut slot {
        Slot::Existing { pdi, reg } => {
            let ch = reg.chs.v.get_mut(*pdi).ok_or(L1Error::UnknownPdi).unwrap();
            let _pd = reg.pds.v.get(*pdi).ok_or(L1Error::UnknownPdi).unwrap();
            ch
        }
        Slot::New { b, .. } => &mut b.ch,
    };
    let x = support::prepare(arg, ch.f58)?;
    support::apply(ch, x)?;
    Ok(slot)
}
/// Other users of the perp dex and clearinghouse drop glue in the same codegen unit, so that glue is called out of
/// line as in the target (0x38f9d40 / 0x38fb820). cfg neg_single_drop_user: no other users.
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
    let f: fn(Slot, support::Arg) -> Result<Slot, L1Error> = std::hint::black_box(dexreg_slot_apply);
    std::mem::forget(std::hint::black_box(f(s, std::hint::black_box(None::<support::Arg>).unwrap())));
}
