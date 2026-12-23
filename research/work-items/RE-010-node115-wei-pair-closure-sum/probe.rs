use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::panic::Location;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K: Ord, V> L1Map<K, V> {
    pub fn new() -> Self { L1Map::Small(VecDeque::new()) }
    pub fn len(&self) -> usize { match self { L1Map::Small(d) => d.len(), L1Map::Large(t) => t.len() } }
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Kind { K0, K1, K2, K3 }

unsafe extern "Rust" { fn ov_event(k: u8, l: &'static Location<'static>); }
#[inline(always)]
#[track_caller]
pub(crate) fn overflow_event(k: u8) { unsafe { ov_event(k, Location::caller()) } }
macro_rules! impl_qty_add {
    ($t:ident) => {
        impl std::ops::Add for $t {
            type Output = $t;
            fn add(self, o: $t) -> $t {
                $t(self.0.checked_add(o.0).unwrap_or_else(|| { overflow_event(0); self.0.saturating_add(o.0) }))
            }
        }
    };
}
#[path = "l1/src/qtys/impl_wei.rs"]
mod impl_wei;
use impl_wei::Wei;

#[derive(Clone)]
pub struct Book { pub map: L1Map<u64, [u64; 4]>, pub extra: [u64; 3] }
pub struct Acc { pub x: u64, pub map: L1Map<u64, [u64; 22]> }
impl Acc { #[inline(never)] pub fn step(&mut self, s: u64) -> u64 { let mut s = s; for i in 0..self.map.len() as u64 { s = opaque(s, i + self.x); } self.x = opaque(self.x, s); s } }
pub struct Ex { pub pad: [u64; 300] }
pub struct Other { pub v: [u64; 8] }

#[inline(never)]
fn opaque(a: u64, b: u64) -> u64 { black_box(a ^ b) }

impl Ex {
    #[inline(never)]
    pub fn settle(&self, other: &Other, amount: u64, flag: bool, book: &Book, x: u64) -> (u64, u64) {
        let mut cow: Cow<'_, Book> = Cow::Borrowed(book);
        let mut acc = Acc { x, map: L1Map::new() };
        let mut f = |k: Kind| -> u64 {
            let mut s = opaque(self.pad[12], other.v[k as usize]);
            s = opaque(s, amount);
            if flag { s = opaque(s, self.pad[16]); }
            let b: &Book = &cow;
            s = opaque(s, b.extra[0]);
            for i in 0..b.map.len() as u64 { s = opaque(s, i); }
            let nb = Book { map: L1Map::new(), extra: [s, amount, self.pad[0x670 / 8]] };
            *cow.to_mut() = nb;
            s = acc.step(s);
            s = opaque(s, self.pad[0x60 / 8]);
            s
        };
        let a = f(Kind::K3);
        let b = f(Kind::K0);
        (a, (Wei(b) + Wei(a)).0)
    }
}

#[inline(never)]
pub fn sum_a(m: BTreeMap<u64, [u64; 22]>) -> u64 { let mut t = 0; for (k, v) in m { t ^= k ^ v[3]; } t }
#[inline(never)]
pub fn sum_b(m: BTreeMap<u64, [u64; 4]>) -> u64 { let mut t = 0; for (k, v) in m { t ^= k ^ v[1]; } t }
#[unsafe(no_mangle)]
pub extern "C" fn drive() {
    black_box(sum_a(black_box(BTreeMap::new())));
    black_box(sum_b(black_box(BTreeMap::new())));
    let ex = Ex { pad: [black_box(1); 300] };
    let o = Other { v: [black_box(2); 8] };
    let bk = Book { map: L1Map::new(), extra: [black_box(3); 3] };
    let r = ex.settle(black_box(&o), black_box(5), black_box(true), black_box(&bk), black_box(7));
    black_box(r);
}
