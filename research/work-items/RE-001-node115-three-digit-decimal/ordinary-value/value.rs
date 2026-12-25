use decimal::{OrdinaryResult::*, write_ordinary_header};
fn main() {
    let args: Vec<_> = std::env::args()
        .skip(1)
        .map(|s| u64::from_str_radix(&s, 16).unwrap())
        .collect();
    let [del, limit, tab, empty, even, odd] = args[..] else {
        panic!()
    };
    let mut count = 0;
    let standard = [0u8; 32];
    let custom = std::array::from_fn(|i| (i + 1) as u8);
    let mut check = |value: &[u8]| {
        for name in [None, Some(&standard), Some(&custom)] {
            for ptr in [0x1020304050607080u64, 0x1020304050607081] {
                let mut actual = [0xa5; 65];
                let mut expected = actual;
                let result =
                    write_ordinary_header(name, value, ptr.try_into().unwrap(), &mut actual);
                let invalid = value
                    .iter()
                    .copied()
                    .map(u64::from)
                    .any(|b| if b > limit { b == del } else { b != tab });
                let want = match name {
                    Some(n) if !invalid => {
                        expected[..32].copy_from_slice(n);
                        let words = if value.is_empty() {
                            [empty, 1, 0, 0]
                        } else if ptr % 2 == 0 {
                            [even, ptr, value.len() as u64, ptr + 1]
                        } else {
                            [odd, ptr, value.len() as u64, ptr]
                        };
                        for (dst, w) in expected[32..64].chunks_exact_mut(8).zip(words) {
                            dst.copy_from_slice(&w.to_le_bytes());
                        }
                        expected[64] = 0;
                        Accepted(value)
                    }
                    _ => {
                        expected[0] = 7;
                        expected[64] = 8;
                        Rejected {
                            release_parsed_name: name == Some(&custom),
                        }
                    }
                };
                assert_eq!((result, actual), (want, expected), "{value:?} ptr={ptr:x}");
                count += 1;
            }
        }
    };
    check(&[]);
    for a in 0..=255 {
        check(&[a]);
        for b in 0..=255 {
            check(&[a, b]);
        }
    }
    let mut long = [0x80; 4097];
    check(&long);
    long[4096] = 0x7f;
    check(&long);
    println!("matched={count} errors=0");
}
