use crate::*;
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub pad4a: [u8; 0x158 - 0x4a],
}
#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[u64; 4]>,
    pub token_infos: Vec<TokenInfo>,
}
impl SpotMeta {
    pub fn token(&self, i: usize) -> &TokenInfo {
        self.token_infos.get(i).unwrap()
    }
    pub fn units(&self, token: usize, amount: u64) -> f64 {
        amount as f64 / POW10[usize::from(self.token(token).wei_decimals)]
    }
}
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
pub struct Books(pub [u64; 2]);
/// Spot ledger at state +0x80.
#[repr(C)]
pub struct Spot {
    pub has_staking_token: bool,
    pub staking_token: usize,
    pub meta: SpotMeta,
    pub pad40: [u64; 178],
}
/// The call keeps `staking_token` from being inlined before ThinLTO.
#[inline(never)]
fn boundary0() {}
impl Spot {
    pub fn staking_token(&self) -> Option<usize> {
        let id = self.staking_token;
        boundary0();
        if self.has_staking_token { Some(id) } else { None }
    }
    #[inline(never)]
    pub fn hold_fits(&self, mut user: User, token: usize, amount: u64) -> bool {
        boundary();
        black_box(&mut user);
        black_box((self as *const _ as usize, token, amount));
        black_box(true)
    }
    #[inline(never)]
    pub fn try_hold(&mut self, mut user: User, token: usize, amount: u64) -> bool {
        boundary();
        black_box(&mut user);
        black_box((self as *const _ as usize, token, amount));
        black_box(true)
    }
    #[inline(never)]
    pub fn token_px(&self, token: usize, books: &Books) -> u64 {
        boundary();
        black_box((self as *const _ as usize, token));
        black_box(books.0[0])
    }
}
#[inline(never)]
pub fn token_name(token: usize, meta: &SpotMeta) -> String {
    boundary();
    black_box(meta as *const _ as usize);
    black_box(String::with_capacity(token))
}
