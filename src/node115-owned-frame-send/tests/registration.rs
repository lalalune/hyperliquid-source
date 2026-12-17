use node115_owned_frame_send::{Poll, TimedSender, chunk_deadlines, lazy_timer};
use std::{
    borrow::Cow,
    cell::RefCell,
    io::{self, Write},
    task::Poll as Timer,
    time::Duration,
};

#[test]
fn ticks() {
    let boundary = u64::MAX / 1000;
    for (sec, ns, start, fraction, tick) in [
        (1, 0, 2, 0, 0),
        (1, 123, 1, 123, 0),
        (1, 124, 1, 123, 1),
        (1, 1_000_123, 1, 123, 1),
        (1, 1_000_124, 1, 123, 2),
        (2, 999_000_000, 1, 999_000_001, 1000),
        (2, 999_000_001, 1, 999_000_000, 1001),
        (3, 0, 1, 900_000_000, 1100),
        (boundary, 612_000_000, 0, 0, u64::MAX - 3),
        (boundary, 613_000_000, 0, 0, u64::MAX - 2),
        (boundary, 614_000_000, 0, 0, u64::MAX - 2),
        (boundary + 1, 0, 0, 0, u64::MAX - 2),
    ] {
        let mut timer = lazy_timer(
            Duration::new(sec, ns),
            Duration::new(start, fraction),
            |actual| {
                println!("tick {sec} {ns} {start} {fraction} {actual}");
                assert_eq!(tick, actual);
                || Timer::Ready(())
            },
        );
        assert_eq!(timer(), Timer::Ready(()));
    }
}

#[test]
#[should_panic(expected = "overflow when adding duration to instant")]
fn rounding_overflows_only_on_poll() {
    let mut timer = lazy_timer(
        Duration::new(i64::MAX as u64, 999_000_001),
        Duration::ZERO,
        |_| || Timer::Pending,
    );
    let _ = timer();
}

struct Lease<'a>(&'a RefCell<Vec<&'static str>>, &'static str);
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(self.1)
    }
}

struct Writer(usize);
impl Write for Writer {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.0 == 0 {
            return Ok(b.len());
        }
        self.0 -= 1;
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        unreachable!()
    }
}

#[test]
fn register_once_and_release_after_outer_handle() {
    for (blocks, cancel) in [(0, false), (2, false), (1, true)] {
        let log = RefCell::new(Vec::new());
        let mut writer = Writer(blocks);
        let arm = chunk_deadlines(
            Duration::from_nanos(1),
            || Duration::from_secs(9),
            |_, at| {
                let handle = Lease(&log, "handle");
                lazy_timer(at, Duration::from_secs(8), move |tick| {
                    assert_eq!(tick, 1001);
                    let _keep = &handle;
                    handle.0.borrow_mut().push("register");
                    let entry = Lease(handle.0, "entry");
                    move || {
                        let _keep = &entry;
                        entry.0.borrow_mut().push("poll");
                        Timer::Pending
                    }
                })
            },
        );
        let mut sender = TimedSender::from_selected(Cow::Owned(vec![1, 2, 3]), arm).unwrap();
        for _ in 0..blocks {
            assert_eq!(sender.poll(&mut writer).unwrap(), Poll::Pending);
        }
        if !cancel {
            assert_eq!(sender.poll(&mut writer).unwrap(), Poll::Complete);
        }
        drop(sender);
        println!("events {blocks} {cancel} {:?}", log.borrow());
        let expected: &[&str] = match blocks {
            0 => &["handle"],
            1 => &["register", "poll", "handle", "entry"],
            _ => &["register", "poll", "poll", "handle", "entry"],
        };
        assert_eq!(*log.borrow(), expected);
    }
}
