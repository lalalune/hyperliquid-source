use serde::Serialize;

#[derive(Serialize)]
pub struct N(pub std::num::NonZeroU64);
#[derive(Serialize)]
pub struct M(pub std::num::NonZeroU64);

#[derive(Serialize)]
pub struct NmPair {
    #[serde(skip_serializing_if = "is_zero")]
    pub n: std::cell::Cell<u64>,
    pub m: M,
}

fn is_zero(n: &std::cell::Cell<u64>) -> bool { n.get() == 0 }

macro_rules! company {
    ($($C:ident, $a:ident, $b:ident);*) => {$(
        #[derive(Serialize)]
        pub struct $C { pub $a: N, pub $b: M, pub z: u64 }
    )*};
}
company!(C0, n0, m0; C1, n1, m1; C2, n2, m2; C3, n3, m3; C4, n4, m4; C5, n5, m5; C6, n6, m6; C7, n7, m7);

#[derive(Serialize)]
pub struct Outer { pub a: u64, pub s: NmPair, pub v: Vec<NmPair>, pub c0: C0, pub c1: C1, pub c2: C2, pub c3: C3, pub c4: C4, pub c5: C5, pub c6: C6, pub c7: C7 }

#[inline(never)]
pub fn write(v: &Outer) -> String {
    let mut w: Vec<u64> = std::hint::black_box(Vec::new());
    w.reserve(std::hint::black_box(7));
    std::hint::black_box(w);
    serde_json::to_string_pretty(v).unwrap()
}
