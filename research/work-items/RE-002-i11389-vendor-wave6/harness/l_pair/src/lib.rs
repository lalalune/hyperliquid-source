#![forbid(unsafe_code)]
use serde::Deserialize;
use serde::de::value::U8Deserializer;
use std::hint::black_box;

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug)]
pub struct BoleToken(pub usize);

pub mod exch {
    use serde::Deserialize;
    #[derive(Deserialize, PartialEq, Eq, Debug)]
    pub enum TwoVar32 {
        A(u64, u64, u64),
        B(u64, u64, u64),
    }
}

#[inline(never)]
fn elem<'a, T: Deserialize<'a>>(x: u8) {
    let _ = black_box(T::deserialize(U8Deserializer::<rmp_serde::decode::Error>::new(x)));
}

#[inline(never)]
pub fn exercise(b: &[u8]) {
    let x = b[0];
    let _ = black_box(rmp_serde::from_slice::<Vec<(BoleToken, exch::TwoVar32)>>(b));
    let _ = black_box(rmp_serde::from_slice::<Vec<(u64, u64)>>(b));
    elem::<exch::TwoVar32>(x);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_and_roundtrip_controls() {
        assert_eq!(std::mem::size_of::<BoleToken>(), 8);
        assert_eq!(std::mem::size_of::<exch::TwoVar32>(), 32);
        assert_eq!(std::mem::size_of::<Option<exch::TwoVar32>>(), 32);
        assert_eq!(std::mem::size_of::<(BoleToken, exch::TwoVar32)>(), 40);
        assert!(rmp_serde::from_slice::<Vec<(BoleToken, exch::TwoVar32)>>(&[0xc4, 0x01, 0x00]).is_err());
    }
}
