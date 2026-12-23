#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Pair { pub user: [u8; 20], pub id: u64 }

#[derive(Clone, Copy, Debug)]
pub struct Slice { pub limit: Option<u64>, pub sz: f64, pub px: f64, pub rest: [u64; 10] }

pub struct Ctx { pub now: u64, pub seed: [u32; 3], pub scale: f64 }

pub fn collect<F: FnMut(Pair) -> Option<Slice>>(pairs: Vec<Pair>, f: F) -> Vec<Slice> {
    pairs.into_iter().filter_map(f).collect()
}

macro_rules! body {
    ($ctx:ident, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $p:ident, $k:expr) => {{
        let mut h = $ctx.now ^ $p.id ^ ($k as u64);
        for (i, x) in $p.user.iter().enumerate() {
            h = h.rotate_left(5) ^ (*x as u64) ^ ($ctx.seed[i % 3] as u64);
            if h % 7 == $k { $a += 1; }
        }
        if h & 1 == 0 { return None; }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 0).rotate_left(1) ^ ((h as f64 / ($ctx.scale + 0.0)) as u64); if h % 11 == 0 { $a += 0; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 1).rotate_left(2) ^ ((h as f64 / ($ctx.scale + 1.0)) as u64); if h % 12 == 0 { $a += 1; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 2).rotate_left(3) ^ ((h as f64 / ($ctx.scale + 2.0)) as u64); if h % 13 == 0 { $a += 2; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 3).rotate_left(4) ^ ((h as f64 / ($ctx.scale + 3.0)) as u64); if h % 14 == 0 { $a += 3; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 4).rotate_left(5) ^ ((h as f64 / ($ctx.scale + 4.0)) as u64); if h % 15 == 0 { $a += 4; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 5).rotate_left(6) ^ ((h as f64 / ($ctx.scale + 5.0)) as u64); if h % 16 == 0 { $a += 5; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 6).rotate_left(7) ^ ((h as f64 / ($ctx.scale + 6.0)) as u64); if h % 17 == 0 { $a += 6; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 7).rotate_left(8) ^ ((h as f64 / ($ctx.scale + 7.0)) as u64); if h % 18 == 0 { $a += 7; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 8).rotate_left(9) ^ ((h as f64 / ($ctx.scale + 8.0)) as u64); if h % 19 == 0 { $a += 8; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 9).rotate_left(10) ^ ((h as f64 / ($ctx.scale + 9.0)) as u64); if h % 20 == 0 { $a += 9; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 10).rotate_left(11) ^ ((h as f64 / ($ctx.scale + 10.0)) as u64); if h % 21 == 0 { $a += 10; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 11).rotate_left(12) ^ ((h as f64 / ($ctx.scale + 11.0)) as u64); if h % 22 == 0 { $a += 11; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 12).rotate_left(13) ^ ((h as f64 / ($ctx.scale + 12.0)) as u64); if h % 23 == 0 { $a += 12; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 13).rotate_left(14) ^ ((h as f64 / ($ctx.scale + 13.0)) as u64); if h % 24 == 0 { $a += 13; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 14).rotate_left(15) ^ ((h as f64 / ($ctx.scale + 14.0)) as u64); if h % 25 == 0 { $a += 14; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 15).rotate_left(16) ^ ((h as f64 / ($ctx.scale + 15.0)) as u64); if h % 26 == 0 { $a += 15; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 16).rotate_left(17) ^ ((h as f64 / ($ctx.scale + 16.0)) as u64); if h % 27 == 0 { $a += 16; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 17).rotate_left(18) ^ ((h as f64 / ($ctx.scale + 17.0)) as u64); if h % 28 == 0 { $a += 17; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 18).rotate_left(19) ^ ((h as f64 / ($ctx.scale + 18.0)) as u64); if h % 29 == 0 { $a += 18; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 19).rotate_left(20) ^ ((h as f64 / ($ctx.scale + 19.0)) as u64); if h % 30 == 0 { $a += 19; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 20).rotate_left(21) ^ ((h as f64 / ($ctx.scale + 20.0)) as u64); if h % 31 == 0 { $a += 20; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 21).rotate_left(22) ^ ((h as f64 / ($ctx.scale + 21.0)) as u64); if h % 32 == 0 { $a += 21; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 22).rotate_left(23) ^ ((h as f64 / ($ctx.scale + 22.0)) as u64); if h % 33 == 0 { $a += 22; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 23).rotate_left(24) ^ ((h as f64 / ($ctx.scale + 23.0)) as u64); if h % 34 == 0 { $a += 23; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 24).rotate_left(25) ^ ((h as f64 / ($ctx.scale + 24.0)) as u64); if h % 35 == 0 { $a += 24; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 25).rotate_left(26) ^ ((h as f64 / ($ctx.scale + 25.0)) as u64); if h % 36 == 0 { $a += 25; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 26).rotate_left(27) ^ ((h as f64 / ($ctx.scale + 26.0)) as u64); if h % 37 == 0 { $a += 26; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 27).rotate_left(28) ^ ((h as f64 / ($ctx.scale + 27.0)) as u64); if h % 38 == 0 { $a += 27; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 28).rotate_left(29) ^ ((h as f64 / ($ctx.scale + 28.0)) as u64); if h % 39 == 0 { $a += 28; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 29).rotate_left(30) ^ ((h as f64 / ($ctx.scale + 29.0)) as u64); if h % 40 == 0 { $a += 29; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 30).rotate_left(31) ^ ((h as f64 / ($ctx.scale + 30.0)) as u64); if h % 41 == 0 { $a += 30; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 31).rotate_left(32) ^ ((h as f64 / ($ctx.scale + 31.0)) as u64); if h % 42 == 0 { $a += 31; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 32).rotate_left(33) ^ ((h as f64 / ($ctx.scale + 32.0)) as u64); if h % 43 == 0 { $a += 32; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 33).rotate_left(34) ^ ((h as f64 / ($ctx.scale + 33.0)) as u64); if h % 44 == 0 { $a += 33; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 34).rotate_left(35) ^ ((h as f64 / ($ctx.scale + 34.0)) as u64); if h % 45 == 0 { $a += 34; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 35).rotate_left(36) ^ ((h as f64 / ($ctx.scale + 35.0)) as u64); if h % 46 == 0 { $a += 35; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 36).rotate_left(37) ^ ((h as f64 / ($ctx.scale + 36.0)) as u64); if h % 47 == 0 { $a += 36; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 37).rotate_left(38) ^ ((h as f64 / ($ctx.scale + 37.0)) as u64); if h % 48 == 0 { $a += 37; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 38).rotate_left(39) ^ ((h as f64 / ($ctx.scale + 38.0)) as u64); if h % 49 == 0 { $a += 38; $d.push(h); }
        h = h.wrapping_mul(0x9e3779b97f4a7c15 ^ 39).rotate_left(40) ^ ((h as f64 / ($ctx.scale + 39.0)) as u64); if h % 50 == 0 { $a += 39; $d.push(h); }
        let sz = (h as f64) * $ctx.scale / (*$b as f64 + 1.0);
        let px = (sz * 1e5).round() / 1e5;
        $c = c_upd($c, h);
        $d.push(h);
        $e ^= h;
        let mut rest = [0u64; 10];
        for i in 0..10 { rest[i] = h.wrapping_mul(i as u64 + 3) ^ $c; }
        Some(Slice { limit: if h & 2 == 0 { None } else { Some(h >> 3) }, sz, px, rest })
    }};
}

#[inline(never)]
fn c_upd(c: u64, h: u64) -> u64 { c.wrapping_add(h) }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mk = || -> Vec<Pair> { args.iter().map(|s| Pair { user: [s.len() as u8; 20], id: s.len() as u64 }).collect() };
    let ctx = Ctx { now: black_box(5), seed: black_box([1, 2, 3]), scale: black_box(1.5) };
    let (mut a, b, mut c, mut d, mut e) = (0u64, black_box(3u64), 0u64, Vec::new(), 0u64);
    let ctxr = &ctx;
    let bb = &b;
    let v1 = collect(mk(), |p| { let b = bb; body!(ctxr, a, b, c, d, e, p, 1) });
    println!("{:?}", black_box(&v1).len());
    let v2 = collect(mk(), |p| { let b = bb; body!(ctxr, a, b, c, d, e, p, 2) });
    println!("{:?}", black_box(&v2).len());
    let v3 = collect(mk(), |p| { let b = bb; body!(ctxr, a, b, c, d, e, p, 3) });
    println!("{:?}", black_box(&v3).len());
    let v4 = collect(mk(), |p| { let b = bb; body!(ctxr, a, b, c, d, e, p, 4) });
    println!("{:?} {} {} {}", black_box(&v4).len(), a, c, e);
}
