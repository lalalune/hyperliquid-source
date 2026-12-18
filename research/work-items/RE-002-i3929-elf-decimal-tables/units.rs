#![forbid(unsafe_code)]

static SCALE: [f64; 256] = {
    let mut result = [1.; 256];
    let mut i = 1;
    while i < result.len() {
        result[i] = result[i - 1] * 10.;
        i += 1;
    }
    result
};

#[repr(C)]
pub struct Perp {
    rows: Vec<[u8; 32]>,
    other: [u64; 7],
    namespace: usize,
}

impl Perp {
    #[inline(always)]
    fn decimals(&self, id: usize) -> u8 {
        let row = if id / 10000 == self.namespace {
            self.rows.get(id % 10000)
        } else {
            None
        };
        row.unwrap()[29]
    }
}

#[repr(C)]
pub struct Spot {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<[u8; 344]>,
}

#[inline(always)]
fn required(t: Option<&[u8; 344]>) -> &[u8; 344] {
    t.unwrap()
}

impl Spot {
    #[inline(always)]
    fn token(&self, id: usize) -> &[u8; 344] {
        required(self.tokens.get(id))
    }
    #[inline(always)]
    fn pair(&self, id: usize) -> &[usize; 4] {
        &self.pairs[id]
    }
}

pub fn spot_size(raw: u64, id: usize, m: &Spot) -> f64 {
    if raw == 0 {
        return 0.;
    }
    let decimals = m.token(m.pair(id)[0])[72];
    raw as f64 / SCALE[decimals as usize]
}

pub fn perp_size(raw: u64, id: usize, m: &Perp) -> f64 {
    if raw == 0 {
        return 0.;
    }
    let decimals = m.decimals(id);
    raw as f64 / SCALE[decimals as usize]
}

#[inline(always)]
fn perp_price(raw: u64, id: usize, m: &Perp) -> f64 {
    raw as f64 / SCALE[(6 - m.decimals(id)) as usize]
}

#[inline(always)]
fn spot_price(raw: u64, id: usize, m: &Spot) -> f64 {
    let pair = m.pair(id);
    let tokens = m.tokens.as_slice();
    let [base, quote, ..] = *pair;
    let decimals = required(tokens.get(quote))[73] - required(tokens.get(base))[72];
    raw as f64 / SCALE[decimals as usize]
}

pub fn one_spot(raw: u64, id: usize, m: &Spot) -> f64 {
    spot_price(raw, id, m)
}

pub fn one_perp(raw: u64, id: usize, m: &Perp) -> f64 {
    perp_price(raw, id, m)
}

pub fn two_spot(raw: &[u64; 2], ctx: &[usize; 35], m: &Spot) -> [f64; 2] {
    let [left, right] = *raw;
    let convert = |x| {
        if x == 0 {
            0.
        } else {
            spot_price(x, ctx[34], m)
        }
    };
    [convert(left), convert(right)]
}

pub fn two_perp(raw: &[u64; 2], ctx: &[usize; 35], m: &Perp) -> [f64; 2] {
    let [left, right] = *raw;
    let convert = |x| {
        if x == 0 {
            0.
        } else {
            perp_price(x, ctx[34], m)
        }
    };
    [convert(left), convert(right)]
}
