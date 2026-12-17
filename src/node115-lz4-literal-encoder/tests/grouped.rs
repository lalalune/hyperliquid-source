//! Independent #115 grouped extension model, RE-012-node115-part-transport-03-proof.
//! Compare the scalar API at each observable stop, distinguishing both native
//! extension refusal PCs even though the public error combines them.
use node115_lz4_literal_encoder::{Error, encode};

// 0x477f7b1..0x477f802. Called after the token for counts >= 270.
// Return the number of bytes published together at 0x477f822.
fn batch(count: usize, spare: usize) -> usize {
    let eligible = (count - 270) / 255;
    eligible.min(spare) & !3
}

// Enter at 0x477f7a0 after a successful 0xf0 token.
fn extensions(count: usize, sink: &mut [u8], used: &mut usize) -> Result<(), usize> {
    let mut excess = count - 15;
    if excess >= 255 {
        let n = batch(count, sink.len() - *used);
        let end = *used + n;
        for group in sink[*used..end].chunks_exact_mut(4) {
            group.copy_from_slice(&[255; 4]);
        }
        *used = end;
        excess -= n * 255;
        // At least one full 255 remains, even if the last group filled the sink.
        loop {
            if *used == sink.len() {
                return Err(0x477f874);
            }
            excess -= 255;
            sink[*used] = 255;
            *used += 1;
            if excess <= 254 {
                break;
            }
        }
    }
    if *used >= sink.len() {
        return Err(0x477f8a7);
    }
    sink[*used] = excess as u8;
    *used += 1;
    Ok(())
}

#[test]
fn compare_grouped_stops() {
    let input: Vec<_> = (0..17_000).map(|i| (i * 37) as u8).collect();
    let mut stops = [0; 4];
    for full in 0..=64 {
        for remainder in [0, 1, 254] {
            let count = 15 + full * 255 + remainder;
            let exact = full + 1 + count;
            for spare in (0..=full + 2).chain([exact - 1, exact, exact + 1]) {
                let capacity = 3 + spare;
                let mut expected = vec![0xa5; capacity + 2];
                let mut actual = expected.clone();
                expected[2] = 0xf0;
                let mut pos = 3;
                let stop = extensions(count, &mut expected[..capacity], &mut pos);
                let (index, result) = match stop {
                    Err(0x477f874) => (0, Err(Error::Extension)),
                    Err(0x477f8a7) => (1, Err(Error::Extension)),
                    Err(pc) => panic!("unexpected stop {pc:x}"),
                    Ok(()) if pos + count > capacity => (2, Err(Error::Literals)),
                    Ok(()) => {
                        expected[pos..pos + count].copy_from_slice(&input[7..7 + count]);
                        pos += count;
                        (3, Ok(()))
                    }
                };
                stops[index] += 1;
                let mut used = 2;
                let got = encode(&input, 7, 7 + count, &mut actual[..capacity], &mut used);
                assert_eq!((got, used), (result, pos), "count={count} spare={spare}");
                assert!(actual == expected, "count={count} spare={spare}");
            }
        }
    }
    assert_eq!(stops, [6240, 195, 585, 390]);
}

// Check the intermediate batch length independently of final output. A model
// grouping the last full 255 would pass a final-bytes-only comparison.
#[test]
fn reciprocal_and_rounding() {
    let mut rows = 0;
    let large = isize::MAX as usize / 255;
    for q in (0..=64).chain(large - 16..=large) {
        for rem in [0, 1, 254] {
            let count = 270 + q * 255 + rem;
            let high = ((count - 270) as u128 * 0x8080808080808081) >> 64;
            for spare in (0..=67).chain([q, q + 1, usize::MAX]) {
                let bound = ((high >> 7) as usize).min(spare);
                let native = if bound < 4 {
                    0
                } else {
                    let next = bound + 1;
                    let low = (next as u32) & 3;
                    next - if low == 0 { 4 } else { low as usize }
                };
                let n = batch(count, spare);
                assert_eq!(n, native, "count={count} spare={spare}");
                assert!(n <= spare && count - 15 - n * 255 >= 255);
                rows += 1;
            }
        }
    }
    assert_eq!(rows, 17466);
}
