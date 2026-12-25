use core::fmt::Write;
#[path = "book/book/impl_insert_order.rs"] pub mod m0;
#[path = "book/book/mod.rs"] pub mod m1;
#[path = "book/book_orders.rs"] pub mod m2;
#[path = "book/level.rs"] pub mod m3;
#[path = "books.rs"] pub mod m4;
#[path = "slab/slab.rs"] pub mod m5;
#[inline(never)] pub fn t0(o: &mut String, a: u64) { let _ = write!(o, "{}%", a); }
#[inline(never)] pub fn t1(o: &mut String, a: u64) { let _ = write!(o, "expected vacant entry {}", a); }
#[inline(never)] pub fn t2(o: &mut String, a: u64) { let _ = write!(o, "SideMap(Bid => {}, Ask => {})", a, a); }
#[inline(never)] pub fn t3(o: &mut String, a: u64) { let _ = write!(o, "Activation {}, retracement {}, best {}", a, a, a); }
