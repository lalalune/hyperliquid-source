//! RE-012 #3911. See RE-012-i3911-lz4-decoder/fast-tokens.
use node115_tcp_stream_frame_lz4::{read_frame, Limits};

#[test]
fn successive_matches_before_slow_tail() {
    for n in [4usize, 6, 14, 16, 18] {
        for tail in 9usize..=11 {
            for room in 33usize..=36 {
                let mut block = ((14 + room) as u32).to_le_bytes().to_vec();
                block.push(0xa0);
                block.extend(b"abcdefghij");
                block.extend([10, 0, 0x40 | (n - 4) as u8]);
                block.extend(b"WXYZ");
                block.extend([n as u8, 0]);
                block.push((tail << 4) as u8);
                block.extend((0..tail).map(|i| 200 + i as u8));
                let mut wire = (block.len() as u32).to_be_bytes().to_vec();
                wire.push(1);
                wire.extend(block);
                let mut input = wire.as_slice();
                let frame = read_frame(&mut input, Limits::shared(128)).unwrap().unwrap();
                assert!(input.is_empty());
                let mut expected = b"abcdefghijabcdWXYZ".to_vec();
                expected.extend_from_within(expected.len() - n..);
                expected.extend((0..tail).map(|i| 200 + i as u8));
                assert_eq!(frame.payload, expected);
                let hex: String = frame.payload.iter().map(|b| format!("{b:02x}")).collect();
                println!("case {n} {tail} {room} {hex}");
            }
        }
    }
}
