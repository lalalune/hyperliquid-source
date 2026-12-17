pub struct Meta {
    pub a: u64,
    pub ptr: *const [u64; 4],
    pub len: usize,
}

#[inline(never)]
pub fn spot_token_wei(meta: &Meta, spot: usize, base: bool, sz: u64, px: u64) -> (usize, Option<u64>) {
    std::hint::black_box((meta.len, spot, base));
    (spot, sz.checked_mul(px))
}

#[inline(never)]
#[track_caller]
pub fn report(kind: bool) {
    std::hint::black_box((kind, std::panic::Location::caller()));
}
