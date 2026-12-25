//! RE-012 #3911. See RE-012-i3911-lz4-decoder/terminal-literals for
//! the sink copy ranges and the capacity/length return comparison.
use node115_lz4_decode::DecodeError;
use node115_tcp_stream_frame_lz4::{read_frame, FrameErrorKind, Limits, StreamDisposition};

fn wire(capacity: usize, bytes: &[u8]) -> Vec<u8> {
    let mut block = (capacity as u32).to_le_bytes().to_vec();
    // Low nibble 15 forces the slow path, even with plenty of slack.
    block.push((bytes.len().min(15) as u8) << 4 | 15);
    if bytes.len() >= 15 {
        let extra = bytes.len() - 15;
        block.extend(std::iter::repeat_n(255, extra / 255));
        block.push((extra % 255) as u8);
    }
    block.extend_from_slice(bytes);
    let mut frame = (block.len() as u32).to_be_bytes().to_vec();
    frame.push(1);
    frame.extend(block);
    frame
}

#[test]
fn terminal_result_across_copy_and_extension_boundaries() {
    let next = [0, 0, 0, 1, 0, 42];
    for n in (0usize..=34).chain([269, 270, 271, 524, 525, 526]) {
        let bytes: Vec<_> = (0..n).map(|i| (i * 37 + 13) as u8).collect();
        for cap in [Some(n), Some(n + 39), n.checked_sub(1)]
            .into_iter()
            .flatten()
        {
            let mut stream = wire(cap, &bytes);
            let consumed = stream.len();
            stream.extend(next);
            let mut input = stream.as_slice();
            let result = read_frame(&mut input, Limits::shared(1024));
            if cap < n {
                let err = result.unwrap_err();
                assert_eq!(err.kind, FrameErrorKind::Lz4(DecodeError::Output));
                assert_eq!(err.bytes_consumed, consumed as u64);
                assert_eq!(err.disposition, StreamDisposition::NextFrameBoundary);
                println!("case {n} {cap} output");
            } else {
                let frame = result.unwrap().unwrap();
                assert!(frame.was_compressed);
                assert_eq!(frame.payload.capacity(), cap);
                assert_eq!(frame.payload, bytes);
                let hex: String = frame.payload.iter().map(|b| format!("{b:02x}")).collect();
                println!(
                    "case {n} {} {} x{hex}",
                    frame.payload.capacity(),
                    frame.payload.len()
                );
            }
            assert_eq!(input, next);
            assert_eq!(
                read_frame(&mut input, Limits::shared(1))
                    .unwrap()
                    .unwrap()
                    .payload,
                [42]
            );
            assert!(input.is_empty());
        }
    }
}
