use bincode_fork::{EncodeError, IoWriter, Writer};
use std::io::{self, Write};

/// Accepts `budget` bytes in total, then fails with `BrokenPipe`, like a
/// socket that takes part of a frame before the connection resets.
struct PartialSink {
    accepted: Vec<u8>,
    budget: usize,
}

impl Write for PartialSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.budget == 0 {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "reset"));
        }
        let n = self.budget.min(buf.len());
        self.accepted.extend_from_slice(&buf[..n]);
        self.budget -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn broken_pipe(index: usize) -> EncodeError {
    EncodeError::Io {
        inner: io::Error::new(io::ErrorKind::BrokenPipe, "reset"),
        index,
    }
}

#[test]
fn partial_write_then_error_reports_bytes_actually_written() {
    let mut writer = IoWriter::new(PartialSink {
        accepted: Vec::new(),
        budget: 2,
    });
    assert_eq!(writer.write(&[10, 20, 30, 40, 50]), Err(broken_pipe(2)));
    assert_eq!(writer.bytes_written(), 2);
    assert_eq!(writer.into_inner().accepted, [10, 20]);
}

#[test]
fn error_index_includes_earlier_writes_and_the_partial_chunk() {
    let mut writer = IoWriter::new(PartialSink {
        accepted: Vec::new(),
        budget: 5,
    });
    writer.write(&[1, 2, 3]).unwrap();
    assert_eq!(writer.write(&[4, 5, 6, 7]), Err(broken_pipe(5)));
    assert_eq!(writer.bytes_written(), 5);
    assert_eq!(writer.into_inner().accepted, [1, 2, 3, 4, 5]);
}

struct InterruptedThenSink {
    interrupted: bool,
    accepted: Vec<u8>,
}

impl Write for InterruptedThenSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.interrupted {
            self.interrupted = true;
            return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
        }
        self.accepted.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn interrupted_write_is_retried() {
    let mut writer = IoWriter::new(InterruptedThenSink {
        interrupted: false,
        accepted: Vec::new(),
    });
    writer.write(&[9, 8, 7]).unwrap();
    assert_eq!(writer.bytes_written(), 3);
    assert_eq!(writer.into_inner().accepted, [9, 8, 7]);
}

struct ZeroSink;

impl Write for ZeroSink {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Ok(0)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn zero_write_is_write_zero_at_current_offset() {
    let mut writer = IoWriter::new(ZeroSink);
    assert_eq!(
        writer.write(&[1]),
        Err(EncodeError::Io {
            inner: io::Error::new(io::ErrorKind::WriteZero, "failed to write whole buffer"),
            index: 0,
        })
    );
    assert_eq!(writer.bytes_written(), 0);
}
