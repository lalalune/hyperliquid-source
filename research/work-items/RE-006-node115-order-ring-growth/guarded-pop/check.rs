use ring::consume::{pop_ready, projected_value};
use std::io::{self, Read};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len() % 61, 0);
    for c in input.chunks_exact(61) {
        let number = |i| u64::from_le_bytes(c[i..i + 8].try_into().unwrap());
        let mut rows = [[0x55; 32]; 8];
        let (cap, mut h, mut n) = (c[0] as usize, c[1] as usize, c[2] as usize);
        rows[h].copy_from_slice(&c[3..35]);
        assert_eq!(projected_value(c[19..31].try_into().unwrap()), number(51));
        let result = pop_ready(&rows[..cap], &mut h, &mut n, number(35), number(43)).unwrap();
        assert_eq!((h, n), (c[59] as usize, c[60] as usize));
        let expected = (n < c[2] as usize).then(|| c[3..15].try_into().unwrap());
        assert_eq!(result, expected);
    }
}
