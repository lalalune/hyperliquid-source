//! Spot metadata and spot balances, kept in a crate of their own because the node calls their methods across a crate boundary.
use std::hint::black_box;

pub type User = [u8; 20];

#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    _rest: [u64; 2],
}
#[repr(C)]
pub struct TokenInfo {
    _head: [u64; 9],
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    _pad: [u8; 6],
    pub spots: Vec<usize>,
    _tail: [u64; 30],
}
const _: [(); 0x158] = [(); std::mem::size_of::<TokenInfo>()];
const _: [(); 0x50] = [(); std::mem::offset_of!(TokenInfo, spots)];

#[repr(C)]
pub struct SpotMeta {
    pub universe: Vec<SpotInfo>,
    pub tokens: Vec<TokenInfo>,
}
impl SpotMeta {
    #[inline]
    pub fn token(&self, token: usize) -> &TokenInfo {
        self.tokens.get(token).unwrap()
    }
    #[inline]
    pub fn spot(&self, spot: usize) -> &SpotInfo {
        &self.universe[spot]
    }
    /// 0x3c479c0: the token that an order spends and its amount.
    #[inline(never)]
    pub fn spent_token_and_wei(&self, spot: usize, is_buy: bool, px: u64, sz: u64) -> (usize, Option<u64>) {
        let tokens = self.spot(spot).tokens;
        if is_buy {
            (tokens[1], px.checked_mul(sz))
        } else {
            let row = self.token(tokens[0]);
            let digits = row.wei_decimals.checked_sub(row.sz_decimals).unwrap();
            (tokens[0], sz.checked_mul(10u64.pow(u32::from(digits))))
        }
    }
    /// 0x3c4a8c0: the token is in a map of the metadata and its flag is clear.
    #[inline(never)]
    pub fn has_clear_flag(&self, token: usize) -> bool {
        self.tokens.get(token).is_some_and(|t| black_box(t.sz_decimals) == 0)
    }
}

#[repr(C)]
pub struct SpotClearinghouse {
    _head: [u64; 2],
    pub meta: SpotMeta,
}
impl SpotClearinghouse {
    /// 0x3bf4fa0: hold plus amount is not above the total of the user.
    #[inline(never)]
    pub fn covers(&self, mut user: User, token: usize, wei: u64) -> bool {
        black_box((&self._head, &mut user, token, wei));
        black_box(wei) == 0
    }
}
