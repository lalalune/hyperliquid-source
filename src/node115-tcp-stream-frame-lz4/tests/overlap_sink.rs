//! RE-012 #3911. See RE-012-i3911-lz4-decoder/overlap-sink.
use node115_tcp_stream_frame_lz4::{read_frame, Limits};

#[test]
fn overlapping_match_before_terminal_literal() {
    let seed: Vec<u8> = (0..48).map(|i| (17 * i + 3) as u8).collect();
    for distance in [2usize, 15, 16, 17, 31, 32, 33, 48] {
        for n in [16usize, 17, 18, 19, 31, 32, 33, 34, 47, 48, 49, 64, 65, 97] {
            if n <= distance {
                continue;
            }
            let mut block = ((seed.len() + n + 1) as u32).to_le_bytes().to_vec();
            block.extend([0xf0 | (n - 4).min(15) as u8, 33]);
            block.extend_from_slice(&seed);
            block.extend((distance as u16).to_le_bytes());
            if n >= 19 {
                block.push((n - 19) as u8);
            }
            block.extend([0x1f, 0xab]);
            let mut wire = (block.len() as u32).to_be_bytes().to_vec();
            wire.push(1);
            wire.extend(block);
            let mut input = wire.as_slice();
            let frame = read_frame(&mut input, Limits::shared(512)).unwrap().unwrap();
            assert!(input.is_empty());
            let (prefix, rest) = frame.payload.split_at(seed.len());
            assert_eq!(prefix, seed);
            let period = &seed[seed.len() - distance..];
            assert!(rest[..n].iter().eq(period.iter().cycle().take(n)));
            assert_eq!(rest[n..], [0xab]);
            let hex: String = rest.iter().map(|b| format!("{b:02x}")).collect();
            println!("case {distance} {n} {hex}");
        }
    }
}
