// MIT. Only tag 2 with present status, inline scalar prefix, and FE/FF failure.
#[derive(Debug, Eq, PartialEq)]
struct Failure {
    result: u64,
    error: [u8; 3],
    charged: usize,
    left: usize,
}

fn reject(mut input: &[u8], limit: usize) -> Option<Failure> {
    input = input.strip_prefix(&[2, 1])?;
    let mut charged = 5;
    for field in 0..5 {
        if field == 4 {
            input = input.strip_prefix(&[1])?;
            charged += 1;
        }
        charged += 8;
        if charged > limit {
            return Some(Failure {
                result: 5,
                error: [2, 0, 0],
                charged,
                left: input.len(),
            });
        }
        let (&marker, tail) = input.split_first()?;
        match marker {
            0..=250 => input = tail,
            254 | 255 => {
                let (expected, left) = if input.len() > 8 {
                    (2, input.len())
                } else {
                    (3, tail.len())
                };
                let found = if marker == 254 { 4 } else { 12 };
                return Some(Failure {
                    result: 5,
                    error: [3, expected, found],
                    charged,
                    left,
                });
            }
            _ => return None,
        }
    }
    None
}

fn main() {
    println!("RE-012-i11360 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301");
    let prefix = [2, 1, 7, 8, 9, 10, 1];
    for (field, (pos, charged)) in [(2, 13), (3, 21), (4, 29), (5, 37), (7, 46)]
        .into_iter()
        .enumerate()
    {
        for (marker, found) in [(254, 4), (255, 12)] {
            for (remaining, expected, left) in [(8, 3, 7), (9, 2, 9)] {
                let mut wire = [0; 16];
                wire[..pos].copy_from_slice(&prefix[..pos]);
                wire[pos] = marker;
                let input = &wire[..pos + remaining];
                let observed = reject(input, charged).unwrap();
                assert_eq!(
                    observed,
                    Failure {
                        result: 5,
                        error: [3, expected, found],
                        charged,
                        left
                    }
                );
                let limited = reject(input, charged - 1).unwrap();
                assert_eq!(
                    (
                        limited.result,
                        limited.error[0],
                        limited.charged,
                        limited.left
                    ),
                    (5, 2, charged, remaining)
                );
                println!("field={} marker={marker} remaining={remaining} {observed:?} limit-1 tag=2 left={remaining}", field+1);
            }
        }
    }
    assert_eq!(reject(&[2, 0, 254], 46), None);
    assert_eq!(reject(&[2, 1, 7, 8, 9, 10, 0, 255], 46), None);
    println!("20 exact-budget cases, 20 one-short cases, 2 absent-option controls passed");
}
