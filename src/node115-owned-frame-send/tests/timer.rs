use node115_owned_frame_send::{Poll, TimedSender};
use std::{
    borrow::Cow,
    cell::RefCell,
    io::{self, Write},
    task::Poll as Timer,
};

struct Guard<'a>(&'a RefCell<Vec<String>>, usize);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(format!("drop {}", self.1));
    }
}

#[test]
fn arm_before_write_reuse_across_pending_release_before_next_arm() {
    struct Sink<'a>(&'a RefCell<Vec<String>>, usize);
    impl Write for Sink<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().push(format!("write {}", bytes.len()));
            self.1 += 1;
            match self.1 {
                1 => Ok(3),
                2 | 4 => Err(io::ErrorKind::WouldBlock.into()),
                3 => Ok(bytes.len()),
                _ => unreachable!(),
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            unreachable!()
        }
    }
    let events = RefCell::new(Vec::new());
    let mut sink = Sink(&events, 0);
    let mut sender = TimedSender::from_selected(Cow::Borrowed(&vec![0; 4_000_000]), |i| {
        events.borrow_mut().push(format!("arm {i}"));
        let guard = Guard(&events, i);
        move || {
            let _keep = &guard;
            guard.0.borrow_mut().push(format!("timer {i}"));
            if i == 0 {
                Timer::Pending
            } else {
                Timer::Ready(())
            }
        }
    })
    .unwrap();
    assert!(events.borrow().is_empty());
    assert_eq!(sender.poll(&mut sink).unwrap(), Poll::Pending);
    assert_eq!(sender.charged(), 4_000_000);
    assert_eq!(
        sender.poll(&mut sink).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(sender.charged(), 4_000_005);
    assert!(sender.is_released());
    drop(sender);
    assert_eq!(
        *events.borrow(),
        [
            "arm 0",
            "write 4000000",
            "write 3999997",
            "timer 0",
            "write 3999997",
            "drop 0",
            "arm 1",
            "write 5",
            "timer 1",
            "drop 1",
        ]
    );
}
