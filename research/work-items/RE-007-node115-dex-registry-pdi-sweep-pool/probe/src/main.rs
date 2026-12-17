//! Clean-room rebuild of node 115 FDEs 0x2bf8ae0 (state St) and 0x54db710 (state St2), 644 B each (issue 3920):
//! an l1/dex_registry sweep that collects the u64 at +0x50 of every clearinghouse into a Vec; for each value it looks
//! up the 0x200-byte per-dex record (state +0x3ac0 / +0x4630; Err 0x156 unwrap), fills an empty Vec from the record's
//! field at +0x188 (direct callee) and hands it with the value to a second direct callee; afterwards it fills another
//! empty Vec from the state field at +0x3ce8 / +0x4858 and hands it to a third direct callee. Sibling of the
//! RE-007-node115-dex-registry-pdi-sweep packet (same collect, lookup and second callee). Offsets, constants and call
//! shapes are read from the target disassembly; names and types are invented (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use support::L1Error;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Ch { _p0: [u8; 0x50], pub pdi: u64, _p1: [u8; 0x510 - 0x58] }
pub struct Sub { pub x: u64 }
pub struct Pool { pub x: u64 }
#[repr(C)]
pub struct Book { _p: [u8; 0x188], pub sub: Sub, _q: [u8; 0x200 - 0x190] }

/// Elements of the two per-call Vecs (align 8). Their drops may unwind (boxed trait object), which gives the
/// target's terminate blocks. cfg neg_plain_ev: no trait objects.
#[cfg(not(neg_plain_ev))]
pub enum Ev { A(String), D(Box<dyn std::any::Any>), B([u64; 0x56]) }
#[cfg(not(neg_plain_ev))]
pub enum Ev2 { A(String), D(Box<dyn std::any::Any>) }
#[cfg(neg_plain_ev)]
pub enum Ev { A(String), B([u64; 0x56]) }
#[cfg(neg_plain_ev)]
pub enum Ev2 { A(String) }

/// The state is not Freeze (interior mutability somewhere), so the record Vec is re-read from the state on every
/// iteration as in the target. cfg neg_freeze_state: plain state.
#[cfg(not(neg_freeze_state))]
type Flag = std::cell::Cell<u64>;
#[cfg(neg_freeze_state)]
type Flag = u64;
#[repr(C)]
pub struct St { _c: Flag, _a: [u8; 0x7b8], pub chs: Vec<Ch>, _b: [u8; 0x3ac0 - 0x7d8], pub books: Vec<Book>, _d: [u8; 0x3ce8 - 0x3ad8], pub pool: Pool }
#[repr(C)]
pub struct St2 { _c: Flag, _a: [u8; 0x1328], pub chs: Vec<Ch>, _b: [u8; 0x4630 - 0x1348], pub books: Vec<Book>, _d: [u8; 0x4858 - 0x4648], pub pool: Pool }
pub trait Host { fn chs(&self) -> &Vec<Ch>; fn books(&self) -> &Vec<Book>; fn pool(&self) -> &Pool; }
impl Host for St { fn chs(&self) -> &Vec<Ch> { &self.chs } fn books(&self) -> &Vec<Book> { &self.books } fn pool(&self) -> &Pool { &self.pool } }
impl Host for St2 { fn chs(&self) -> &Vec<Ch> { &self.chs } fn books(&self) -> &Vec<Book> { &self.books } fn pool(&self) -> &Pool { &self.pool } }

// Direct callees (0x2d2ec90 / 0x2419810 / 0x2d2e980 / 0x241a3c0 for St). All may unwind in the target.
// cfg neg_nounwind_callees: they cannot.
#[inline(never)]
pub fn fill_sub<S: Host>(e: &Sub, st: &S, out: &mut Vec<Ev>) {
    #[cfg(not(neg_nounwind_callees))]
    if std::hint::black_box((e, e.x, st as *const S, out)).1 == 7 { panic!() }
    #[cfg(neg_nounwind_callees)]
    std::hint::black_box((e, e.x, st as *const S, out));
}
#[inline(never)]
pub fn apply<S: Host>(v: Vec<Ev>, pdi: u64, st: &S) {
    #[cfg(not(neg_nounwind_callees))]
    if std::hint::black_box((v, pdi, st as *const S)).1 == 7 { panic!() }
    #[cfg(neg_nounwind_callees)]
    std::hint::black_box((v, pdi, st as *const S));
}
#[inline(never)]
pub fn fill_pool<S: Host>(e: &Pool, st: &S, out: &mut Vec<Ev2>) {
    #[cfg(not(neg_nounwind_callees))]
    if std::hint::black_box((e, e.x, st as *const S, out)).1 == 7 { panic!() }
    #[cfg(neg_nounwind_callees)]
    std::hint::black_box((e, e.x, st as *const S, out));
}
#[inline(never)]
pub fn apply2<S: Host>(v: Vec<Ev2>, st: &S) {
    #[cfg(not(neg_nounwind_callees))]
    if std::hint::black_box((v, st as *const S as usize as u64)).1 == 7 { panic!() }
    #[cfg(neg_nounwind_callees)]
    std::hint::black_box((v, st as *const S as usize as u64));
}

#[inline(never)]
pub fn dexreg_sweep_pool<S: Host>(st: &S) {
    let pdis: Vec<u64> = st.chs().iter().map(|c| c.pdi).collect();
    for pdi in pdis {
        let book = st.books().get(pdi as usize).ok_or(L1Error::UnknownPdi).unwrap();
        let mut v = Vec::new();
        fill_sub(&book.sub, st, &mut v);
        apply(v, pdi, st);
    }
    let mut w = Vec::new();
    fill_pool(st.pool(), st, &mut w);
    apply2(w, st);
}

fn main() {
    let s: &St = std::hint::black_box(None::<&St>).unwrap();
    let f: fn(&St) = std::hint::black_box(dexreg_sweep_pool::<St>);
    f(s);
    let s2: &St2 = std::hint::black_box(None::<&St2>).unwrap();
    let f2: fn(&St2) = std::hint::black_box(dexreg_sweep_pool::<St2>);
    f2(s2);
}
