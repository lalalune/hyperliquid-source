static SCALE: [f64; 256] = {
    let mut values = [1.; 256];
    let mut i = 1;
    while i < values.len() {
        values[i] = values[i - 1] * 10.;
        i += 1;
    }
    values
};

#[no_mangle]
pub fn spot_f64(raw: u64, pair: usize, meta: &SpotMeta) -> f64 {
    let slot = meta.spot(pair);
    let rows = meta.token_infos.as_slice();
    let [base, quote] = slot.tokens;
    raw as f64 / SCALE[digits(rows, base, quote) as usize]
}
