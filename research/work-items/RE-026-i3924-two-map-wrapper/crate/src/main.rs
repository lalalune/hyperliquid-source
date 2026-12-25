#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
use ext::{Ctx, Error, L1Map, Spec, parse};
use std::hint::black_box;

pub struct Exchange(pub u64);
pub struct Other(pub [u64; 4]);
pub struct Out(pub [u64; 13]);

#[inline(never)]
pub fn inner(e: &mut Exchange, flag: bool, a: L1Map<u64, [u64; 2]>, o: &Other, b: L1Map<u64, [u64; 2]>, ctx: &Ctx) -> Result<Out, Error> {
    e.0 += (a.len() + b.len()) as u64 + o.0[1] + ctx.0[2] + flag as u64;
    black_box(&a); black_box(&b); black_box(o); black_box(ctx);
    Ok(Out([e.0; 13]))
}

#[inline(never)]
pub fn wrap(e: &mut Exchange, flag: bool, x: &Spec, o: &Other, y: &Spec, ctx: &Ctx) -> Result<Out, Error> {
    let a = parse(x, ctx)?;
    let b = parse(y, ctx)?;
    inner(e, flag, a, o, b, ctx)
}

#[inline(never)]
pub fn rows(m: std::collections::BTreeMap<u64, [u64; 2]>) -> Vec<(u64, [u64; 2])> {
    m.into_iter().collect()
}

#[inline(never)]
pub fn call_a(e: &mut Exchange, x: &Spec, o: &Other, y: &Spec, ctx: &Ctx) -> bool {
    wrap(e, true, x, o, y, ctx).is_ok()
}

#[inline(never)]
pub fn call_b(e: &mut Exchange, x: &Spec, o: &Other, y: &Spec, ctx: &Ctx) -> u64 {
    match wrap(e, false, y, o, x, ctx) { Ok(v) => v.0[3], Err(Error::Other(s)) => s.len() as u64, Err(_) => 7 }
}

fn main() {
    let mut e = Exchange(1);
    let (x, o, y, c) = black_box((Spec(2), Other([3; 4]), Spec(4), Ctx([5; 4])));
    black_box(call_a(&mut e, &x, &o, &y, &c));
    black_box(call_b(&mut e, &x, &o, &y, &c));
    black_box(rows(black_box(Default::default())));
}
