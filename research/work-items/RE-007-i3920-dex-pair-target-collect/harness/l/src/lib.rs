mod l1map;
use l1map::L1Map;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Pair { pub hi: f64, pub lo: f64 }

#[repr(C)]
struct Row { pub head: [u64; 7], pub pair: Pair, pub tail: [u64; 7] }

#[derive(Clone, Copy)]
pub enum Kind { A, B, C, D }

#[repr(C)]
pub struct St {
    pub p0: [u8; 0xbf0],
    pub a: Pair,
    pub p1: [u8; 0x3dd0 - 0xbf0 - 16],
    pub c: Pair,
    pub p2: [u8; 0x3e88 - 0x3dd0 - 16],
    pub d: Pair,
    pub p3: [u8; 0x4058 - 0x3e88 - 16],
    map: L1Map<[u64; 22], Row>,
    pub p4: [u64; 2],
    pub b: Pair,
    pub tail: [u64; 8],
}

#[inline(never)]
fn recompute(st: &mut St, kind: Kind) { black_box((st, kind as u8)); }

#[inline(never)]
pub fn set_pair(st: &mut St, kind: Kind, lo: f64, hi: f64) {
    let targets: Vec<&mut Pair> = match kind {
        Kind::A => vec![&mut st.a],
        Kind::B => std::iter::once(&mut st.b).chain(st.map.iter_mut().map(|(_, r)| &mut r.pair)).collect(),
        Kind::C => vec![&mut st.c],
        Kind::D => vec![&mut st.d],
    };
    for p in targets {
        *p = Pair { hi: lo, lo: hi };
    }
    recompute(st, kind);
}

