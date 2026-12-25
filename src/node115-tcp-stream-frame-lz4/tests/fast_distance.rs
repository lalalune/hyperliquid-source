//! RE-012 #3911. See RE-012-i3911-lz4-decoder/fast-distance.
use node115_lz4_decode::DecodeError;
use node115_tcp_stream_frame_lz4::{read_frame, FrameErrorKind, Limits, StreamDisposition};

#[test]
fn distance_after_short_literals() {
    for width in 5u8..=14 {
        for distance in [0, 4, u16::from(width), u16::from(width) + 1, 256, 65535] {
            let mut block = 35u32.to_le_bytes().to_vec();
            block.push(width << 4);
            block.extend(0..width);
            block.extend(distance.to_le_bytes());
            block.push(0xe0);
            block.extend(200..214);
            let mut wire = (block.len() as u32).to_be_bytes().to_vec();
            wire.push(1);
            wire.extend(block);
            let consumed = wire.len();
            wire.extend([0, 0, 0, 1, 0, 99]);
            let mut input = wire.as_slice();
            let limits = Limits::shared(128);
            let result = read_frame(&mut input, limits);
            let outcome = if distance == 0 || distance > width.into() {
                let err = result.unwrap_err();
                assert_eq!(err.disposition, StreamDisposition::NextFrameBoundary);
                assert_eq!(err.bytes_consumed, consumed as u64);
                match err.kind {
                    FrameErrorKind::Lz4(DecodeError::ZeroOffset) => "zero",
                    FrameErrorKind::Lz4(DecodeError::History) => "history",
                    other => panic!("{other:?}"),
                }
            } else {
                let start = width - distance as u8;
                let expected: Vec<_> = (0..width).chain(start..start + 4).chain(200..214).collect();
                assert_eq!(result.unwrap().unwrap().payload, expected);
                "ok"
            };
            assert_eq!(read_frame(&mut input, limits).unwrap().unwrap().payload, [99]);
            assert!(input.is_empty());
            println!("case {width} {distance} {outcome}");
        }
    }
}
