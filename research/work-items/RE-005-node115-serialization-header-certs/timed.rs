pub struct Timed(pub u64, pub Sig);
pub struct Sig(pub [u64; 4], pub [u64; 4], pub u8);
#[inline(never)]
pub fn host_timed(rows: &mut [([u8; 20], Timed)]) {
    rows.sort_by(cmp_key);
}

#[inline(never)]
pub fn append(
    v: &mut Vec<([u8; 20], Timed)>,
    x: ([u8; 20], Timed),
    n: usize,
    a: &mut Vec<u64>,
    b: &mut Vec<Aligned>,
    c: &mut Vec<[u8; 20]>,
) {
    a.reserve(n);
    b.reserve(n);
    c.reserve(n);
    v.push(x)
}
#[repr(align(32))]
pub struct Aligned(pub [u8; 32]);
