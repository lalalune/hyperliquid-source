use std::io::{self, ErrorKind, Read};
use node115_tcp_stream_frame_lz4::{
    read_frame, FrameErrorKind, Limits, ReadStage, StreamDisposition,
};

#[test]
fn fill_rejects_over_reporting_reader_without_panic_or_corruption() {
    struct OverReport {
        calls: usize,
    }
    impl Read for OverReport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls == 1 {
                buf[0] = 0;
                Ok(1)
            } else {
                Ok(usize::MAX)
            }
        }
    }

    let mut reader = OverReport { calls: 0 };
    let err = read_frame(
        &mut reader,
        Limits {
            frame_payload: 64,
            decoded_capacity: 64,
        },
    )
    .unwrap_err();
    assert_eq!(
        err.kind,
        FrameErrorKind::Io {
            stage: ReadStage::Header,
            kind: ErrorKind::InvalidData,
        }
    );
    assert_eq!(err.bytes_consumed, 1);
    assert_eq!(err.disposition, StreamDisposition::DiscardStream);
}
