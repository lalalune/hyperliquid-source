//! RE-012 #3911. See RE-012-i3911-lz4-decoder/match-sink.
use node115_lz4_decode::DecodeError;
use node115_tcp_stream_frame_lz4::{read_frame, FrameErrorKind, Limits, StreamDisposition};

#[test]
fn terminal_run_after_nonoverlapping_match() {
    let seed: Vec<u8> = (0..80).map(|i| (i * 37 + 13) as u8).collect();
    for n in [4usize, 18, 19, 31, 32, 33, 63, 64, 65] {
        let mut rooms = vec![n - 1, n, n + 1, 31, 32, 33, 63, 64, 65, 96];
        rooms.sort_unstable();
        rooms.dedup();
        for room in rooms {
            let cap = seed.len() + room;
            let mut block = (cap as u32).to_le_bytes().to_vec();
            block.extend([0xf0 | (n - 4).min(15) as u8, 65]);
            block.extend_from_slice(&seed);
            block.extend(80u16.to_le_bytes());
            if n >= 19 {
                block.push((n - 19) as u8);
            }
            block.extend([0x1f, 0xee]);
            let mut wire = (block.len() as u32).to_be_bytes().to_vec();
            wire.push(1);
            wire.extend(block);
            let consumed = wire.len();
            let next = [0, 0, 0, 1, 0, 42];
            wire.extend(next);
            let mut input = wire.as_slice();
            let result = read_frame(&mut input, Limits::shared(512));
            assert_eq!(input, next);
            if room <= n {
                let error = result.unwrap_err();
                assert_eq!(error.kind, FrameErrorKind::Lz4(DecodeError::Output));
                assert_eq!(error.bytes_consumed, consumed as u64);
                assert_eq!(error.disposition, StreamDisposition::NextFrameBoundary);
                println!("case {n} {room} output");
            } else {
                let frame = result.unwrap().unwrap();
                assert!(frame.was_compressed);
                assert_eq!(frame.payload.capacity(), cap);
                assert_eq!(frame.payload, [&seed[..], &seed[..n], &[0xee]].concat());
                let hex: String = frame.payload.iter().map(|b| format!("{b:02x}")).collect();
                println!("case {n} {room} {} {hex}", frame.payload.len());
            }
        }
    }
}
