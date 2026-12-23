//! Rust layout probe for the metadata reads at 0x434f660 and 0x434f790.
#[path = "../../../src/action-dispatch/src/rewards/scale.rs"]
mod scale;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

#[repr(C)]
pub struct Token {
    prefix: [u8; 0x48],
    size: u8,
    wei: u8,
    rest: [u8; 0x10e],
}
#[repr(C)]
pub struct Meta {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<Token>,
}
impl Meta {
    fn decimals(&self, index: usize) -> (u8, u8) {
        let row = self.token(index);
        (row.size, row.wei)
    }
}

pub fn entry(amount: u64, token: usize, price: u64, meta: &Meta) -> Option<u64> {
    scale::entry(amount, token, price, |t| meta.decimals(t))
}

pub fn value(amount: u64, token: usize, price: u64, up: bool, meta: &Meta) -> Option<u64> {
    scale::value(amount, token, price, up, |t| meta.decimals(t))
}
