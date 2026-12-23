use node115_tcp_stream_frame_lz4::{read_frame, FrameErrorKind, Limits};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let max = fields.next().unwrap().parse().unwrap();
        let flag = fields.next().unwrap().parse().unwrap();
        let capacity: u32 = fields.next().unwrap().parse().unwrap();
        let mut bytes = vec![0, 0, 0, 6, flag];
        bytes.extend(capacity.to_le_bytes());
        bytes.extend([0x10, b'x']);
        let mut stream = &bytes[..];
        let result = match read_frame(&mut stream, Limits::shared(max)) {
            Err(e) => match e.kind {
                FrameErrorKind::OverLimit(_) => "outer".to_string(),
                FrameErrorKind::Lz4(kind) => format!("{kind:?}"),
                other => panic!("{other:?}"),
            },
            Ok(Some(frame)) if frame.was_compressed => {
                assert_eq!(frame.payload, b"x");
                "decoded".to_string()
            }
            Ok(Some(frame)) => {
                assert_eq!(frame.payload, bytes[5..]);
                "raw".to_string()
            }
            Ok(None) => panic!(),
        };
        println!("{result}");
    }
}
