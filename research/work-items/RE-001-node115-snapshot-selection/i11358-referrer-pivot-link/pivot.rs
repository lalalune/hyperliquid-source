// Independent #115 layout probe. Only the first 20 bytes are interpreted.

type Row = ([u8; 20], [u8; 60]);
#[inline(never)]
unsafe fn sample(
    mut a: *const Row,
    mut b: *const Row,
    mut c: *const Row,
    width: usize,
) -> *const Row {
    if width >> 3 > 0 {
        let q = width / 8;
        let pick = |p: *const Row| sample(p, p.add(4 * q), p.add(7 * q), q);
        a = pick(a);
        b = pick(b);
        c = pick(c);
    }
    let ab = (*a).0 < (*b).0;
    if ab != ((*a).0 < (*c).0) {
        a
    } else if ab != ((*b).0 < (*c).0) {
        c
    } else {
        b
    }
}
/// # Safety
/// p must point to n initialized contiguous rows, n >= 33.
#[no_mangle]
pub unsafe fn outer(p: *const Row, n: usize) -> *const Row {
    let q = n / 8;
    sample(p, p.add(q * 4), p.add(q * 7), q)
}
