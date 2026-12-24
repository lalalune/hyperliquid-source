use node115_three_digit_decimal::write_method_header;
use std::num::NonZeroU64;

fn check(value: &[u8], tag: u8) {
    let scratch = std::array::from_fn(|i| 0x80 + i as u8);
    let mut out = [0x55; 65];
    let token = NonZeroU64::new(0x1020304050607080).unwrap();
    let accepted = write_method_header(value, scratch, token, &mut out);
    assert_eq!(accepted, tag != 11);
    for (i, actual) in out.into_iter().enumerate() {
        let expected = match (tag, i) {
            (11, 0) => 7,
            (11, 64) => 8,
            (11, _) => 0x55,
            (_, 64) => 3,
            (_, 0) => tag,
            (9, 1..=15) => value.get(i - 1).copied().unwrap_or(0),
            (9, 16) => value.len() as u8,
            (10, 8..=15) => (token.get() >> (8 * (i - 8))) as u8,
            (10, 16..=23) => (value.len() >> (8 * (i - 16))) as u8,
            (_, 1..=23) => scratch[i],
            _ => 0x55,
        };
        assert_eq!(actual, expected, "value {value:?} offset {i}");
    }
}

fn main() {
    for (tag, word) in [
        "OPTIONS", "GET", "POST", "PUT", "DELETE", "HEAD", "TRACE", "CONNECT", "PATCH",
    ]
    .iter()
    .enumerate()
    {
        check(word.as_bytes(), tag as u8);
    }
    check(b"", 11);
    let table = std::fs::read(std::env::args_os().nth(1).unwrap()).unwrap();
    let mut count = 10;
    for len in 1..=16 {
        let mut word = vec![b'x'; len];
        for i in 0..len {
            for b in 0..=255u8 {
                word[i] = b;
                check(
                    &word,
                    if table[b as usize] == 0 {
                        11
                    } else if len < 15 {
                        9
                    } else {
                        10
                    },
                );
                count += 1;
            }
            word[i] = b'x';
        }
    }
    check(&[b'a'; 257], 10);
    println!(
        "{} method cases, all 65 output bytes checked per case",
        count + 1
    );
}
