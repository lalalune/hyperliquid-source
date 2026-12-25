use super::*;

/// 0x120 bytes.
#[repr(C)]
pub struct Row { pub w: [u64; 36] }
/// 0x200 bytes with a vector of rows at 0.
#[repr(C)]
pub struct Owner { pub rows: Vec<Row>, pub rest: [u64; 61] }
pub struct Ctx { pub k: [u64; 8] }

// The closure bodies stand for node functions that the helpers call out of line; only their size matters.
macro_rules! body { ($e:expr, $c:expr; $($n:literal)*) => {{
    let mut a: Vec<u64> = Vec::new();
    $( if black_box($e[$n % 36]) > black_box($c.k[$n % 8]) { black_box(&mut a).push($e[$n % 36] ^ $c.k[$n % 8]); } )*
    black_box(a);
}} }

/// Every row of every owner: the inner parallel iterator runs inside the outer fold.
#[inline(never)]
pub fn perps(v: &mut [Owner], c: &Ctx) {
    v.par_iter_mut().flat_map(|o| o.rows.par_iter_mut()).for_each(|r| body!(r.w, c; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19));
}
/// The same pass over one slice of rows.
#[inline(never)]
pub fn spots(v: &mut [Row], c: &Ctx) {
    v.par_iter_mut().for_each(|r| body!(r.w, c; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20));
}
/// 24-byte map entries: hash, key, value.
#[inline(never)]
pub fn assets(m: &IndexMap<u64, u64>, c: &Ctx) {
    m.par_iter().for_each(|(k, v)| { body!([*k + *v; 36], c; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28); black_box((k, v)); });
}
