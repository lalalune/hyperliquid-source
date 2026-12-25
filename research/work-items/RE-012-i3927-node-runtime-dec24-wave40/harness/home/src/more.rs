//! Other users of the generic code, without a claim about the node. Their only purpose is the size of the codegen units.
use net_utils::channel::{Receiver, Sender};

pub struct T<const N: usize>([u64; N]);
#[inline(never)] fn s1(s: &Sender<T<3>>, x: u64) -> bool { s.send(T([x; 3])).is_ok() }
#[inline(never)] fn r1(s: &mut Receiver<T<3>>) -> u64 { s.rx.try_recv().map_or(0, |x| x.0[0]) }
#[inline(never)] fn s2(s: &Sender<T<4>>, x: u64) -> bool { s.send(T([x; 4])).is_ok() }
#[inline(never)] fn r2(s: &mut Receiver<T<4>>) -> u64 { s.rx.try_recv().map_or(0, |x| x.0[0]) }
#[inline(never)] fn r3(s: &mut Receiver<T<5>>) -> u64 { s.rx.try_recv().map_or(0, |x| x.0[0]) }
#[inline(never)] fn r4(s: &mut Receiver<T<6>>) -> u64 { s.rx.try_recv().map_or(0, |x| x.0[0]) }
#[inline(never)] fn r5(s: &mut Receiver<T<7>>) -> u64 { s.rx.try_recv().map_or(0, |x| x.0[0]) }
#[inline(never)] fn r6(s: &mut Receiver<T<8>>) -> u64 { s.rx.try_recv().map_or(0, |x| x.0[0]) }
#[inline(never)] fn r7(s: &mut Receiver<T<9>>) -> u64 { s.rx.try_recv().map_or(0, |x| x.0[0]) }
#[inline(never)] fn r8(s: &mut Receiver<T<10>>) -> u64 { s.rx.try_recv().map_or(0, |x| x.0[0]) }
#[inline(never)] pub fn walk1(v: Vec<[u64; 3]>) -> u64 { let mut n = 0; for x in v { if x[0] == 3 { break; } n += x[1]; } n }
#[inline(never)] pub fn walk2(v: Vec<[u64; 4]>) -> u64 { let mut n = 0; for x in v { if x[0] == 3 { break; } n += x[1]; } n }
#[inline(never)] pub fn walk3(v: Vec<[u64; 5]>) -> u64 { let mut n = 0; for x in v { if x[0] == 3 { break; } n += x[1]; } n }
#[inline(never)] pub fn walk4(v: Vec<[u64; 6]>) -> u64 { let mut n = 0; for x in v { if x[0] == 3 { break; } n += x[1]; } n }
#[inline(never)] pub fn walk5(v: Vec<[u64; 7]>) -> u64 { let mut n = 0; for x in v { if x[0] == 3 { break; } n += x[1]; } n }
#[inline(never)] pub fn walk6(v: Vec<[u64; 8]>) -> u64 { let mut n = 0; for x in v { if x[0] == 3 { break; } n += x[1]; } n }
#[inline(never)] pub fn walk7(v: Vec<[u64; 9]>) -> u64 { let mut n = 0; for x in v { if x[0] == 3 { break; } n += x[1]; } n }
#[inline(never)] pub fn fill1(v: &mut Vec<[u32; 3]>, x: u32) { v.push([x; 3]); v.insert(1, [x; 3]); v.remove(2); v.truncate(9); }
#[inline(never)] pub fn fill2(v: &mut Vec<[u32; 4]>, x: u32) { v.push([x; 4]); v.insert(1, [x; 4]); v.remove(2); v.truncate(9); }
#[inline(never)] pub fn fill3(v: &mut Vec<[u32; 5]>, x: u32) { v.push([x; 5]); v.insert(1, [x; 5]); v.remove(2); v.truncate(9); }
#[inline(never)] pub fn fill4(v: &mut Vec<[u32; 6]>, x: u32) { v.push([x; 6]); v.insert(1, [x; 6]); v.remove(2); v.truncate(9); }
#[inline(never)] pub fn fill5(v: &mut Vec<[u32; 7]>, x: u32) { v.push([x; 7]); v.insert(1, [x; 7]); v.remove(2); v.truncate(9); }

#[inline(never)]
pub fn run() {
    use std::hint::black_box as bb;
    bb(s1 as fn(_, _) -> _);
    bb(r1 as fn(_) -> _);
    bb(s2 as fn(_, _) -> _);
    bb(r2 as fn(_) -> _);
    bb(r3 as fn(_) -> _);
    bb(r4 as fn(_) -> _);
    bb(r5 as fn(_) -> _);
    bb(r6 as fn(_) -> _);
    bb(r7 as fn(_) -> _);
    bb(r8 as fn(_) -> _);
    bb(walk1 as fn(_) -> _);
    bb(walk2 as fn(_) -> _);
    bb(walk3 as fn(_) -> _);
    bb(walk4 as fn(_) -> _);
    bb(walk5 as fn(_) -> _);
    bb(walk6 as fn(_) -> _);
    bb(walk7 as fn(_) -> _);
    bb(fill1 as fn(_, _));
    bb(fill2 as fn(_, _));
    bb(fill3 as fn(_, _));
    bb(fill4 as fn(_, _));
    bb(fill5 as fn(_, _));
}
