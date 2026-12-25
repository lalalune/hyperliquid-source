// Token rows and the conversion of an amount in the smallest unit to a float.
// Included in the module of the collector: the table must share its codegen unit.
use callee::class_token;

static POW10: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

#[repr(C)]
pub struct TokenInfo {
    head: [u8; 0x49],
    wei_decimals: u8,
    tail: [u8; 0x158 - 0x4a],
}
const _: () = assert!(size_of::<TokenInfo>() == 0x158);

#[repr(C)]
pub struct SpotMeta {
    a: [u64; 3],
    tokens: Vec<TokenInfo>,
    b: [u64; 3],
    classes: [u64; 4],
}

impl SpotMeta {
    #[inline]
    fn token(&self, token: u64) -> &TokenInfo {
        self.tokens.get(token as usize).unwrap()
    }
    #[inline]
    fn to_f64(&self, token: u64, wei: u64) -> f64 {
        wei as f64 / POW10[self.token(token).wei_decimals as usize]
    }
    #[inline]
    fn human(&self, token: u64, wei: u64) -> f64 {
        class_token(&self.classes, token);
        self.to_f64(token, wei)
    }
}

#[cfg(test)]
fn sample(decimals: &[u8]) -> SpotMeta {
    let token = |&wei_decimals| TokenInfo { head: [0; 0x49], wei_decimals, tail: [0; 0x158 - 0x4a] };
    SpotMeta { a: [0; 3], tokens: decimals.iter().map(token).collect(), b: [0; 3], classes: [0; 4] }
}
