//! Four-limb product on the EVM action path. Only the arithmetic is projected.
type Word = [u64; 4];

#[inline(never)]
fn overflowing_mul(left: Word, right: Word) -> (Word, bool) {
    let mut result = [0; 4];
    let overflow = ruint::algorithms::addmul(&mut result, &left, &right);
    (result, overflow)
}

#[inline(never)]
pub fn price(left: Word, right: Word) -> Word {
    let mut result = overflowing_mul(left, right);
    if !result.1 {
        return result.0;
    }
    result = overflowing_mul(left, right);
    if !result.1 {
        return result.0;
    }
    [u64::MAX; 4]
}

fn main() {
    std::hint::black_box(price as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        let top = [0, 0, 0, 1 << 63];
        let one = [1, 0, 0, 0];
        let two = [2, 0, 0, 0];
        let max = [u64::MAX; 4];
        assert_eq!(overflowing_mul(max, [0; 4]), ([0; 4], false));
        assert_eq!(overflowing_mul(max, one), (max, false));
        assert_eq!(overflowing_mul(top, two), ([0; 4], true));
        assert_eq!(price(top, two), max);
        assert_eq!(price(max, max), max);
        assert_eq!(price([u64::MAX, 0, 0, 0], two), [u64::MAX - 1, 1, 0, 0]);
    }

    #[test]
    fn basis_products() {
        for i in 0..256 {
            for j in 0..256 {
                let bit = |p: usize| {
                    let mut value = [0; 4];
                    value[p / 64] = 1u64 << (p % 64);
                    value
                };
                let (a, b) = (bit(i), bit(j));
                let high = i + j >= 256;
                let expected = if high { [0; 4] } else { bit(i + j) };
                assert_eq!(overflowing_mul(a, b), (expected, high));
                assert_eq!(price(a, b), if high { [u64::MAX; 4] } else { expected });
            }
        }
    }
}
