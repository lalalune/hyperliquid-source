#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct U256(pub [u64; 4]);

impl From<u64> for U256 {
    #[inline]
    fn from(x: u64) -> Self {
        let mut ret = [0u64; 4];
        ret[0] = x;
        Self(ret)
    }
}

pub fn force_grow_h160(v: &mut Vec<[u8; 20]>, x: [u8; 20]) {
    v.push(x);
}

pub fn force_grow_u256(v: &mut Vec<U256>, x: U256) {
    v.push(x);
}
