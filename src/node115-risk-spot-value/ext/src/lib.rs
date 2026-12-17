pub struct Meta {
    pub a: u64,
    pub ptr: *const [u64; 4],
    pub len: usize,
}

pub struct Px(pub u64);

#[inline(never)]
pub fn token_px(sc: *const u8, token: usize, ctx: &u64) -> Option<&Px> {
    std::hint::black_box((sc, token, ctx));
    None
}

#[inline(never)]
pub fn token_value(amount: u64, token: usize, px: &Px, flag: bool, meta: &Meta) -> Option<u64> {
    std::hint::black_box((token, flag, meta.len));
    amount.checked_mul(px.0)
}

#[inline(never)]
#[track_caller]
pub fn report(kind: bool) {
    std::hint::black_box((kind, std::panic::Location::caller()));
}
