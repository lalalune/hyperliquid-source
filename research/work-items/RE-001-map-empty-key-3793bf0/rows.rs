#![forbid(unsafe_code)]
pub mod l1;
use l1::L1Map;
use std::hint::black_box;
#[derive(serde::Deserialize, Ord, PartialOrd, Eq, PartialEq)]
enum Empty {}
type Map = L1Map<Empty, ()>;
pub fn exercise_all(s: &str) {
    let _ = black_box(rmp_serde::from_slice::<Map>(s.as_bytes()));
    let _ = black_box(serde_json::from_str::<Map>(s));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_rows_only() {
        assert_eq!(std::mem::size_of::<(Empty, ())>(), 0);
        for bytes in [&[0xc4, 0][..], &[0x90]] {
            assert!(rmp_serde::from_slice::<Map>(bytes).is_ok());
        }
        for byte in 0..=255 {
            assert!(rmp_serde::from_slice::<Map>(&[0xc4, 1, byte]).is_err());
        }
        for bytes in [
            &[0xc4, 1][..],
            &[0x91, 0x92, 0, 0xc0],
            &[0x91, 0x90],
            &[0x91, 0x92, 0xa1, b'x', 0xc0],
        ] {
            assert!(rmp_serde::from_slice::<Map>(bytes).is_err());
        }
        assert!(serde_json::from_str::<Map>("[]").is_ok());
        assert!(serde_json::from_str::<Map>("[[\"x\",null]]").is_err());
    }
}
