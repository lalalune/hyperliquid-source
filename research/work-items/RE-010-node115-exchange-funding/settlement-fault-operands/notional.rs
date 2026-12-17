// Independent panic-path comparison. The other eleven oracle words are opaque.
#[no_mangle]
#[inline(never)]
pub fn checked_notional(prices: &[[u64; 12]], asset: u64, size: i64) -> i64 {
    let price = prices[(asset % 10_000) as usize][0];
    if size == 0 {
        return 0;
    }
    i64::try_from(price)
        .ok()
        .and_then(|value| value.checked_mul(size))
        .unwrap()
}

fn main() {
    std::hint::black_box(checked_notional as *const ());
}
