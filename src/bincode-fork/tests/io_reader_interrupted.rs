//! `IoReader` must retry `ErrorKind::Interrupted` reads (the std `Read`
//! contract, as `read_exact` does) instead of failing the decode, while
//! still surfacing EOF as `UnexpectedEnd` and other I/O errors as `Io`.

use std::io::{self, Cursor, Read};

use bincode_fork::{DecodeError, DecoderImpl, IoReader, standard};

/// Reader that returns `Interrupted` `interrupts` times, then delegates.
struct FlakyReader {
    interrupts: usize,
    inner: Cursor<Vec<u8>>,
}

impl Read for FlakyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.interrupts > 0 {
            self.interrupts -= 1;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        self.inner.read(buf)
    }
}

struct FailReader;

impl Read for FailReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::ConnectionReset))
    }
}

#[test]
fn io_reader_retries_interrupted_reads() {
    // Varint u64 300 = [251, 44, 1]; interrupt before and during the payload.
    let reader = FlakyReader {
        interrupts: 3,
        inner: Cursor::new(vec![251, 44, 1]),
    };
    let mut dec = DecoderImpl::new(IoReader::new(reader), standard());
    assert_eq!(dec.read_u64().unwrap(), 300);
}

#[test]
fn io_reader_still_reports_eof_and_real_io_errors() {
    let reader = FlakyReader {
        interrupts: 1,
        inner: Cursor::new(vec![251, 44]),
    };
    let mut dec = DecoderImpl::new(IoReader::new(reader), standard());
    assert!(matches!(
        dec.read_u64(),
        Err(DecodeError::UnexpectedEnd { .. })
    ));

    let mut dec = DecoderImpl::new(IoReader::new(FailReader), standard());
    assert!(matches!(dec.read_u64(), Err(DecodeError::Io { .. })));
}
