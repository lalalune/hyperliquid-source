//! Adversarial #3911 boundary tests for node115-owned-frame-send.

use node115_owned_frame_send::{FrameSender, Poll, TimedSender, chunk_deadlines, lazy_timer};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::io::{self, Write};
use std::task::Poll as TaskPoll;
use std::time::Duration;

struct ScriptedWriter {
    results: std::collections::VecDeque<io::Result<usize>>,
    out: Vec<u8>,
}

impl Write for ScriptedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.results.pop_front().unwrap_or(Ok(buf.len())) {
            Ok(n) => {
                let take = n.min(buf.len());
                self.out.extend_from_slice(&buf[..take]);
                Ok(n)
            }
            Err(e) => Err(e),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn timed_sender_timeout_on_would_block_and_post_failure_retry() {
    let armed = RefCell::new(Vec::new());
    let mut sender = TimedSender::from_selected(Cow::Owned(vec![1, 2, 3]), |idx| {
        armed.borrow_mut().push(idx);
        let mut polls = 0usize;
        move || {
            polls += 1;
            if polls == 1 {
                TaskPoll::Pending
            } else {
                TaskPoll::Ready(())
            }
        }
    })
    .unwrap();

    let mut w = ScriptedWriter {
        results: [
            Err(io::ErrorKind::WouldBlock.into()),
            Err(io::ErrorKind::WouldBlock.into()),
        ]
        .into(),
        out: Vec::new(),
    };

    assert_eq!(sender.poll(&mut w).unwrap(), Poll::Pending);
    assert_eq!(sender.charged(), 8);
    assert!(!sender.is_released());
    assert_eq!(sender.poll(&mut w).unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(sender.is_released());
    assert_eq!(*armed.borrow(), vec![0]);

    // Subsequent poll after failure returns InvalidInput
    assert_eq!(
        sender.poll(&mut w).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn write_all_retries_interrupted_and_rejects_oversize_writer_count() {
    let sender = FrameSender::from_selected(Cow::Borrowed(b"hi")).unwrap();
    let mut w = ScriptedWriter {
        results: [
            Err(io::ErrorKind::Interrupted.into()),
            Ok(3),
            Err(io::ErrorKind::Interrupted.into()),
            Ok(4),
        ]
        .into(),
        out: Vec::new(),
    };
    assert_eq!(sender.write_all(&mut w).unwrap(), 7);
    assert_eq!(w.out, [0, 0, 0, 2, 0, b'h', b'i']);

    // Writer returning count > remaining triggers WriteZero (BOUNDS_FAILURE)
    let mut bad_sender = FrameSender::new(b"x", 1).unwrap();
    let mut bad_writer = ScriptedWriter {
        results: [Ok(99)].into(),
        out: Vec::new(),
    };
    assert_eq!(
        bad_sender.poll(&mut bad_writer).unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
    assert!(bad_sender.is_released());
}

#[test]
fn lazy_timer_rounds_up_and_chunk_deadlines_uses_30_year_fallback() {
    let registered = RefCell::new(Vec::new());
    let mut timer = lazy_timer(
        Duration::from_millis(10) + Duration::from_nanos(1),
        Duration::from_millis(5),
        |tick| {
            registered.borrow_mut().push(tick);
            || TaskPoll::Pending
        },
    );
    assert_eq!(timer(), TaskPoll::Pending);
    assert_eq!(timer(), TaskPoll::Pending);
    // Registered once; 10ms + 1ns + 999_999ns = 11ms, minus 5ms epoch = 6ms
    assert_eq!(*registered.borrow(), vec![6]);

    // chunk_deadlines falls back to now + 946_080_000s (30 years) when timeout overflows i64::MAX secs
    let calls = Cell::new(0usize);
    let mut factory = chunk_deadlines(
        Duration::from_secs(i64::MAX as u64),
        || {
            calls.set(calls.get() + 1);
            Duration::from_secs(100)
        },
        |idx, at| (idx, at),
    );
    assert_eq!(factory(0), (0, Duration::from_secs(100 + 946_080_000)));
    assert_eq!(calls.get(), 2);
}
