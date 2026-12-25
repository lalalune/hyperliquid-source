#[repr(C)]
pub struct Row([u64; 5], f64, [u64; 5]);
fn key(x: &Row) -> u64 {
    let v = x.1.to_bits();
    if v >> 63 != 0 {
        !v
    } else {
        v | (1 << 63)
    }
}
pub fn sort(a: &mut [Row]) {
    a.sort_by(|x, y| key(y).cmp(&key(x)))
}
