#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
extern crate ev;
use std::collections::BTreeSet;
use std::hint::black_box;

extern "Rust" {
    #[track_caller]
    fn overflow_event(code: u8);
}

#[repr(C)]
pub struct Ex {
    pad: [u8; 0x7bc],
    flag: bool,
    pad2: [u8; 0xb78 - 0x7bd],
    set: BTreeSet<[u8; 20]>,
}

#[repr(u16)]
pub enum R {
    A([u128; 6]) = 0,
    B(Vec<Pay>) = 0x1a2,
    U = 0x1a3,
}

pub struct Pay(u64);
impl Drop for Pay {
    #[inline(never)]
    fn drop(&mut self) { if black_box(self.0) == 7 { panic!("x") } }
}

pub enum Who {
    A,
    User([u8; 20]),
    C(u64),
}

#[inline(never)]
#[track_caller]
pub fn record(ex: &mut Ex, user: &Who, r: R) -> R {
    if let R::U = r {
        ex.flag = false;
        if let Who::User(a) = *user {
            ex.set.insert(a);
        }
        unsafe { overflow_event(9) };
    }
    r
}

mod callers {
    use super::*;
    #[inline(never)]
    pub fn c1(ex: &mut Ex, u: &Who) -> R { record(ex, u, black_box(R::U)) }
    #[inline(never)]
    pub fn c2(ex: &mut Ex, u: &Who) -> R { record(ex, u, black_box(R::B(vec![Pay(1)]))) }
}

fn main() {
    let ex2: &mut Ex = black_box(Box::leak(Box::new(black_box(None::<Ex>).unwrap())));
    black_box(callers::c1(ex2, &Who::C(3)));
    black_box(callers::c2(ex2, &Who::A));
    let ex: &mut Ex = black_box(Box::leak(Box::new(black_box(None::<Ex>).unwrap())));
    let u = black_box(Who::User([1u8; 20]));
    let r = record(ex, &u, black_box(R::U));
    black_box(&r);
    let r2 = record(ex, &Who::A, black_box(R::B(vec![Pay(1)])));
    black_box(&r2);
}
