//! Independent grouped-store model for the four #115 excess loops.
//! Compare the production scalar reduction at every short-capacity cut.
use node115_lz4_match_sequence::{Error, emit};

// Both #115 compressors publish one length after the four-byte stores.
// Leave at least one FF for the checked scalar loop if capacity permits.
fn grouped_prefix(sink: &mut [u8], used: &mut usize, remaining: u64) -> u64 {
    let free = sink.len() - *used;
    let eligible = (remaining / 255).saturating_sub(1);
    let count = eligible.min(free as u64) as usize & !3;
    if count == 0 {
        return remaining;
    }
    let end = *used + count;
    for word in sink[*used..end].chunks_exact_mut(4) {
        word.copy_from_slice(&[255; 4]);
    }
    *used = end;
    remaining - count as u64 * 255
}

#[cfg(test)]
mod tests {
    use super::grouped_prefix;

    // Reproduce the multiply-high, shift, increment and conditional move
    // observed in both compressor bodies, independently of grouped_prefix division.
    fn native_prefix(excess: u64, free: usize) -> usize {
        if excess < 255 {
            return 0;
        }
        let product = (excess - 255) as u128 * 0x8080_8080_8080_8081;
        let limit = ((product >> 71) as usize).min(free);
        if limit < 4 {
            return 0;
        }
        let n = limit + 1;
        let tail = n & 3;
        n - if tail == 0 { 4 } else { tail }
    }

    #[test]
    fn before_scalar_tail() {
        let lengths = (0..=32)
            .flat_map(|q| [0, 1, 254].map(|r| q * 255 + r))
            .chain([u64::MAX - 15]);
        for excess in lengths {
            for free in 0..=33 {
                let mut sink = [0x51; 40];
                let mut used = 3;
                let rest = grouped_prefix(&mut sink[..3 + free], &mut used, excess);
                let count = native_prefix(excess, free);
                assert_eq!(used, 3 + count, "excess={excess} free={free}");
                assert_eq!(rest, excess - 255 * count as u64);
                assert_eq!(sink[..3], [0x51; 3]);
                assert!(sink[3..used].iter().all(|&b| b == 255));
                assert!(sink[used..].iter().all(|&b| b == 0x51));
            }
        }
    }
}

#[test]
fn compare_both_extensions_at_capacity_cuts() {
    for q in 0..=32 {
        for remainder in [0, 1, 254] {
            let excess = q * 255 + remainder;
            let length = 15 + excess;
            let literals = vec![0x65; length];
            for literal in [false, true] {
                for free in 0..=q + 1 {
                    let mut expected = [0x51; 40];
                    let mut used = 2;
                    expected[used] = if literal { 0xf0 } else { 0x0f };
                    used += 1;
                    if !literal {
                        expected[used..used + 2].copy_from_slice(&[0x34, 0x12]);
                        used += 2;
                    }
                    let cap = used + free;
                    let mut left = grouped_prefix(&mut expected[..cap], &mut used, excess as u64);
                    let status = loop {
                        if used == cap {
                            break Err(if literal {
                                Error::LiteralExtension
                            } else {
                                Error::MatchExtension
                            });
                        }
                        expected[used] = left.min(255) as u8;
                        used += 1;
                        if left < 255 {
                            // The largest cut ends exactly after the terminator.
                            break if literal {
                                Err(Error::Literals)
                            } else {
                                Ok(())
                            };
                        }
                        left -= 255;
                    };
                    let mut actual = [0x51; 40];
                    let mut cursor = 2;
                    let (input, extra) = if literal {
                        (&literals[..], 0)
                    } else {
                        (&[][..], length as u64)
                    };
                    let result = emit(input, extra, 0x1234, &mut actual[..cap], &mut cursor);
                    assert_eq!(
                        (result, cursor, actual),
                        (status, used, expected),
                        "literal={literal} excess={excess} free={free}"
                    );
                }
            }
        }
    }
}
