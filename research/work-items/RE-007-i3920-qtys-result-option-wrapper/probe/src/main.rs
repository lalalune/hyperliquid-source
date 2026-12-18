mod err;
pub mod qtys {
    use crate::err::L1Error;
    use std::hint::black_box;
    #[derive(Clone, Copy)]
    pub struct Pair { pub a: u64, pub b: u64 }
    #[inline(never)]
    pub fn inner(a: &u64, b: &u64, c: &u64, d: &u64, e: &u64, f: &u64, g: Pair, h: &u64) -> Result<u64, L1Error> {
        let v = black_box(*a ^ *b ^ *c ^ *d ^ *e ^ *f ^ g.a ^ g.b ^ *h);
        if black_box(v) == 7 { return Err(black_box(L1Error::S1(String::from("x")))); }
        if black_box(v) == 9 { return Err(black_box(L1Error::Amt(v))); }
        Ok(v)
    }
    #[inline(never)]
    pub fn sink0(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 2), Err(_) => black_box(0) } }
    #[inline(never)]
    pub fn sink1(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 3), Err(_) => black_box(1) } }
    #[inline(never)]
    pub fn sink2(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 4), Err(_) => black_box(2) } }
    #[inline(never)]
    pub fn sink3(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 5), Err(_) => black_box(3) } }
    #[inline(never)]
    pub fn sink4(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 6), Err(_) => black_box(4) } }
    #[inline(never)]
    pub fn sink5(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 7), Err(_) => black_box(5) } }
    #[inline(never)]
    pub fn sink6(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 8), Err(_) => black_box(6) } }
    #[inline(never)]
    pub fn sink7(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 9), Err(_) => black_box(7) } }
    #[inline(never)]
    pub fn sink8(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 10), Err(_) => black_box(8) } }
    #[inline(never)]
    pub fn sink9(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 11), Err(_) => black_box(9) } }
    #[inline(never)]
    pub fn sink10(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 12), Err(_) => black_box(10) } }
    #[inline(never)]
    pub fn sink11(e: Result<u64, L1Error>, k: u64) -> u64 { match e { Ok(v) => v.wrapping_add(k * 13), Err(_) => black_box(11) } }
    #[inline(never)]
    pub fn wrapper(a: &u64, b: &u64, c: &u64, d: &u64, e: &u64, f: &u64, g: Pair, h: &u64) -> Option<u64> {
        match inner(a, b, c, d, e, f, g, h) { Ok(v) => Some(v), Err(e) => { drop(e); None } }
    }
}
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let x = std::hint::black_box(3u64);
    let f = std::hint::black_box(qtys::wrapper as fn(&u64, &u64, &u64, &u64, &u64, &u64, qtys::Pair, &u64) -> Option<u64>);
    println!("{:?}", f(&x, &x, &x, &x, &x, &x, qtys::Pair { a: x, b: x }, &x));
    let g0 = std::hint::black_box(qtys::sink0 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g0(std::hint::black_box(Ok(x)), x));
    let g1 = std::hint::black_box(qtys::sink1 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g1(std::hint::black_box(Ok(x)), x));
    let g2 = std::hint::black_box(qtys::sink2 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g2(std::hint::black_box(Ok(x)), x));
    let g3 = std::hint::black_box(qtys::sink3 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g3(std::hint::black_box(Ok(x)), x));
    let g4 = std::hint::black_box(qtys::sink4 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g4(std::hint::black_box(Ok(x)), x));
    let g5 = std::hint::black_box(qtys::sink5 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g5(std::hint::black_box(Ok(x)), x));
    let g6 = std::hint::black_box(qtys::sink6 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g6(std::hint::black_box(Ok(x)), x));
    let g7 = std::hint::black_box(qtys::sink7 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g7(std::hint::black_box(Ok(x)), x));
    let g8 = std::hint::black_box(qtys::sink8 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g8(std::hint::black_box(Ok(x)), x));
    let g9 = std::hint::black_box(qtys::sink9 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g9(std::hint::black_box(Ok(x)), x));
    let g10 = std::hint::black_box(qtys::sink10 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g10(std::hint::black_box(Ok(x)), x));
    let g11 = std::hint::black_box(qtys::sink11 as fn(Result<u64, err::L1Error>, u64) -> u64); println!("{}", g11(std::hint::black_box(Ok(x)), x));
    if let Err(e) = std::hint::black_box(qtys::inner(&x, &x, &x, &x, &x, &x, qtys::Pair { a: x, b: x }, &x)) { println!("{:?}", e); }
}
