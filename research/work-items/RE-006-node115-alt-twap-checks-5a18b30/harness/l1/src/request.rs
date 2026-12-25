//! The order as the action carries it. MIT.
use crate::tracker::*;
pub struct Bounds(pub Option<(String, u8)>, pub Option<String>);
#[repr(C)]
pub struct Request {
    pub bounds: Option<Bounds>,
    pub pair: usize,
    pub size: u64,
    pub minutes: u64,
    pub side: bool,
    pub reduce: bool,
    pub random: bool,
}
const _: [(); 0x58] = [(); size_of::<Request>()];
/// Bulk so that this module keeps a unit of its own.
#[inline(never)]
pub fn show(r: &Request, out: &mut String) {
    use std::fmt::Write;
    if r.size > 0 { let _ = write!(out, "0 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 0 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 1 { let _ = write!(out, "1 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 1 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 2 { let _ = write!(out, "2 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 2 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 3 { let _ = write!(out, "3 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 3 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 4 { let _ = write!(out, "4 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 4 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 5 { let _ = write!(out, "5 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 5 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 6 { let _ = write!(out, "6 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 6 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 7 { let _ = write!(out, "7 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 7 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 8 { let _ = write!(out, "8 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 8 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 9 { let _ = write!(out, "9 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 9 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 10 { let _ = write!(out, "10 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 10 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 11 { let _ = write!(out, "11 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 11 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 12 { let _ = write!(out, "12 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 12 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 13 { let _ = write!(out, "13 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 13 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 14 { let _ = write!(out, "14 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 14 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 15 { let _ = write!(out, "15 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 15 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 16 { let _ = write!(out, "16 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 16 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 17 { let _ = write!(out, "17 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 17 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 18 { let _ = write!(out, "18 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 18 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 19 { let _ = write!(out, "19 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 19 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 20 { let _ = write!(out, "20 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 20 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 21 { let _ = write!(out, "21 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 21 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 22 { let _ = write!(out, "22 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 22 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 23 { let _ = write!(out, "23 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 23 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 24 { let _ = write!(out, "24 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 24 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 25 { let _ = write!(out, "25 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 25 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 26 { let _ = write!(out, "26 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 26 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 27 { let _ = write!(out, "27 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 27 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 28 { let _ = write!(out, "28 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 28 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
    if r.size > 29 { let _ = write!(out, "29 {} {:x} {:?} {:o}", r.size, r.pair, r.minutes, r.pair); }
    if let Some(Bounds(Some((a, b)), c)) = &r.bounds { if *b == 29 { out.push_str(a); } if let Some(c) = c { out.push_str(c); } }
}
#[inline(never)]
pub fn renew(r: &mut Request, n: u64) {
    let bounds = (n > 3).then(|| Bounds((n > 5).then(|| (format!("{n}"), 3)), (n > 9).then(|| format!("{n:x}"))));
    *r = Request { bounds, pair: 1, size: n, minutes: n, side: n > 7, reduce: false, random: false };
}
fn hash(user: &User, mut h: u64) -> u64 {
    for b in user { h = h.rotate_left(5) ^ *b as u64; if *b == 9 { h ^= h >> 7; } }
    h
}
fn seen(b: &Request, user: &User, reference: u64, w: u64) -> Result<Checked<Spec>, Error> {
    if b.size % 7 == 3 { return Err(Error::Misc([w as u128; 6])); }
    if b.size % 11 == 3 { return Err(Error::First); }
    Ok(Checked { trigger: b.bounds.as_ref().map(|x| (w, x.1.is_some())), spec: Spec { asset: b.pair, sz: b.size, seconds: b.minutes as f64, limit_px: hash(user, reference), reduce_only: b.reduce, randomize: b.random, is_buy: b.side } })
}
/// Stand-ins for 0x22e5380 and 0x22e5090.
#[inline(never)]
pub fn check_perp(r: &Request, user: User, reference: u64, m: &Meta) -> Result<Checked<Spec>, Error> { seen(r, &user, reference, m.0[3]) }
#[inline(never)]
pub fn check_spot(r: &Request, user: User, reference: u64, m: &SpotAll) -> Result<Checked<SpotSpec>, Error> { seen(r, &user, reference, m.1.0[4] ^ 5).map(|c| Checked { trigger: c.trigger, spec: SpotSpec(c.spec) }) }
