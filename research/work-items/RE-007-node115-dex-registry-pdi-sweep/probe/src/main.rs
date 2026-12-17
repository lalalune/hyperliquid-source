//! Clean-room rebuild of node 115 FDEs 0x2bf9660 / 0x54dcd30 (state St) and 0x54dca80 (state St2), 684 B each
//! (issue 3920): an l1/dex_registry sweep that collects the u64 at +0x50 of every clearinghouse into a Vec, then for
//! each value looks up a 0x200-byte per-dex record (state +0x3ac0 / +0x4630; Err 0x156 unwrap), and for every
//! 0x120-byte item of that record builds an empty Vec, fills it (direct callee) and hands it, with item.+0x110 / 10000,
//! to a second direct callee. Offsets, constants and call shapes are read from the target disassembly; names and
//! types are invented (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use support::L1Error;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Ch { _p0: [u8; 0x50], pub pdi: u64, _p1: [u8; 0x510 - 0x58] }
#[repr(C)]
pub struct Item { _p: [u8; 0x110], pub id: u64, _q: u64 }
#[repr(C)]
pub struct Book { pub items: Vec<Item>, _p: [u8; 0x200 - 0x18] }

/// Element of the per-item Vec (0x2b8 B, align 8). Its drop may unwind (boxed trait object), which gives the
/// target's separate cleanup path with a terminate block. cfg neg_plain_ev: no trait object (657 B).
#[cfg(not(neg_plain_ev))]
pub enum Ev { A(String), D(Box<dyn std::any::Any>), B([u64; 0x56]) }
#[cfg(neg_plain_ev)]
pub enum Ev { A(String), B([u64; 0x56]) }

/// The state is not Freeze (interior mutability somewhere), so the record Vec is re-read from the state on every
/// outer iteration as in the target. cfg neg_freeze_state: plain state, the loads are hoisted.
#[cfg(not(neg_freeze_state))]
type Flag = std::cell::Cell<u64>;
#[cfg(neg_freeze_state)]
type Flag = u64;
#[repr(C)]
pub struct St { _c: Flag, _a: [u8; 0x7b8], pub chs: Vec<Ch>, _b: [u8; 0x3ac0 - 0x7d8], pub books: Vec<Book> }
#[repr(C)]
pub struct St2 { _c: Flag, _a: [u8; 0x1328], pub chs: Vec<Ch>, _b: [u8; 0x4630 - 0x1348], pub books: Vec<Book> }
pub trait Host { fn chs(&self) -> &Vec<Ch>; fn books(&self) -> &Vec<Book>; }
impl Host for St { fn chs(&self) -> &Vec<Ch> { &self.chs } fn books(&self) -> &Vec<Book> { &self.books } }
impl Host for St2 { fn chs(&self) -> &Vec<Ch> { &self.chs } fn books(&self) -> &Vec<Book> { &self.books } }

/// Direct callees (0x23fd480 / 0x2419810 for the first St copy). Both may unwind in the target (the caller keeps the
/// item field load before the call and has a landing pad that drops the Vec). cfg neg_nounwind_callees: they cannot
/// unwind, so the field load folds into the multiply ahead of the call and the pads change.
#[inline(never)]
pub fn fill<S: Host>(e: &Item, st: &S, out: &mut Vec<Ev>) {
    #[cfg(not(neg_nounwind_callees))]
    if std::hint::black_box((e, st as *const S, out)).0.id == 7 { panic!() }
    #[cfg(neg_nounwind_callees)]
    std::hint::black_box((e, st as *const S, out));
}
#[inline(never)]
pub fn apply<S: Host>(v: Vec<Ev>, pdi: u64, st: &S) {
    #[cfg(not(neg_nounwind_callees))]
    if std::hint::black_box((v, pdi, st as *const S)).1 == 7 { panic!() }
    #[cfg(neg_nounwind_callees)]
    std::hint::black_box((v, pdi, st as *const S));
}

#[inline(never)]
pub fn dexreg_sweep<S: Host>(st: &S) {
    let pdis: Vec<u64> = st.chs().iter().map(|c| c.pdi).collect();
    for pdi in pdis {
        let book = st.books().get(pdi as usize).ok_or(L1Error::UnknownPdi).unwrap();
        for e in book.items.iter() {
            let id = e.id;
            let mut v = Vec::new();
            fill(e, st, &mut v);
            apply(v, id / 10000, st);
        }
    }
}

fn main() {
    let s: &St = std::hint::black_box(None::<&St>).unwrap();
    let f: fn(&St) = std::hint::black_box(dexreg_sweep::<St>);
    f(s);
    let s2: &St2 = std::hint::black_box(None::<&St2>).unwrap();
    let f2: fn(&St2) = std::hint::black_box(dexreg_sweep::<St2>);
    f2(s2);
}
