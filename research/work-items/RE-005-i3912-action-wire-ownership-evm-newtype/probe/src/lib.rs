// MIT. Independently authored schema wrapper, grounded in the caller's type name.
use serde::Deserialize;
use alt_evm_primitives::FixedBytes;
#[derive(Deserialize)]
pub struct EvmTxHash(pub FixedBytes<32>);
#[inline(never)]
pub fn decode(bytes: &[u8]) -> Result<EvmTxHash, rmp_serde::decode::Error> {
    EvmTxHash::deserialize(&mut rmp_serde::Deserializer::from_read_ref(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn byte_widths_and_truncations() {
        for width in 0..=40usize {
            for prefix in [vec![0xc4, width as u8], vec![0xc5, 0, width as u8], vec![0xc6, 0, 0, 0, width as u8]] {
                let mut input = prefix;
                input.extend((0..width).map(|i| (i * 17) as u8));
                assert_eq!(decode(&input).is_ok(), width == 32);
                if width == 32 {
                    assert_eq!(decode(&input).unwrap().0.0, std::array::from_fn(|i| (i * 17) as u8));
                    for end in 0..input.len() { assert!(decode(&input[..end]).is_err()); }
                }
            }
        }
    }
    #[test]
    fn all_single_byte_markers_are_incomplete_or_wrong_type() {
        for marker in 0..=255 { assert!(decode(&[marker]).is_err()); }
    }
    #[test]
    fn array_and_hex_forms() {
        let mut a = vec![0xdc, 0, 32]; a.extend(0..32);
        assert_eq!(decode(&a).unwrap().0.0, std::array::from_fn(|i| i as u8));
        let mut s = vec![0xd9, 66]; s.extend_from_slice(b"0x");
        s.extend(std::iter::repeat_n(b'a', 64));
        assert_eq!(decode(&s).unwrap().0.0, [0xaa;32]);
        for cut in 0..s.len() { assert!(decode(&s[..cut]).is_err()); }
        s[2]=b'X'; assert!(decode(&s).is_err());
    }
}
