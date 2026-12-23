//! A non-address-taken caller with three clone sites keeps <OrderCore as Clone>::clone out of line (build device).
use order::OrderCore;
#[inline(never)] pub fn cc(x: &OrderCore, y: &OrderCore, z: &OrderCore, f: u8) -> (u64, OrderCore) { match f { 0 => (1, x.clone()), 1 => (2, y.clone()), _ => (3, z.clone()) } }
pub fn run(b: &[u8]) {
    let p = std::hint::black_box(b.as_ptr() as *const OrderCore);
    let r = unsafe { cc(&*p, &*p.add(1), &*p.add(2), b[0]) };
    std::hint::black_box(r);
}
