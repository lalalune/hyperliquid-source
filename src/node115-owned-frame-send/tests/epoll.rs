use node115_owned_frame_send::{Poll, TimedSender, WriteDriver, dispatch_epoll};
use std::{
    borrow::Cow,
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};

fn record(flags: u32, token: u64) -> [u8; 12] {
    let mut bytes = [0; 12];
    bytes[..4].copy_from_slice(&flags.to_le_bytes());
    bytes[4..].copy_from_slice(&token.to_le_bytes());
    bytes
}
#[derive(Default)]
struct Count(AtomicUsize);
impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, SeqCst);
    }
}
#[test]
fn admitted_flags() {
    for high in [0, 0x2000, 0x80000000, 0xffffffe0] {
        for low in 0..32 {
            let flags = high | low;
            let driver = WriteDriver::default();
            let count = Arc::new(Count::default());
            let current = Waker::from(count.clone());
            let mut sender =
                TimedSender::from_selected(Cow::Borrowed(b"x"), |_| || std::task::Poll::Pending)
                    .unwrap();
            let budget = Cell::new(Some(2));
            let sent = Cell::new(0);
            let mut send = |data: &[u8]| {
                sent.set(data.len());
                Ok(data.len())
            };
            let mut drive = || {
                driver
                    .drive(
                        &mut sender,
                        &mut send,
                        &budget,
                        &|| unreachable!(),
                        &current,
                    )
                    .unwrap()
            };
            assert_eq!(drive(), Poll::Pending);
            let mut signal = false;
            dispatch_epoll(&[record(flags, 0x100000001)], &mut signal, |id| {
                assert_eq!(id, 0x100000001);
                &driver
            });
            assert!(!signal);
            let complete = drive() == Poll::Complete;
            assert_eq!(sent.get(), if complete { 6 } else { 0 });
            assert_eq!(sender.charged(), 6);
            println!(
                "eptrace {flags} {} {} {}",
                driver.shared.load(SeqCst),
                count.0.load(SeqCst),
                u8::from(complete)
            );
        }
    }
}
#[test]
fn repeated_and_reserved_tokens() {
    let a = WriteDriver::default();
    let b = WriteDriver::default();
    let mut signal = false;
    let mut seen = Vec::new();
    dispatch_epoll(
        &[
            record(4, 0),
            record(1, 2),
            record(8, 1),
            record(8, 3),
            record(4, 2),
        ],
        &mut signal,
        |token| {
            seen.push(token);
            if token == 2 { &a } else { &b }
        },
    );
    assert!(signal);
    assert_eq!(seen, [2, 3, 2]);
    assert_eq!(a.shared.load(SeqCst), 0x20003);
    assert_eq!(b.shared.load(SeqCst), 0x10028);
    dispatch_epoll(&[], &mut signal, |_| unreachable!());
    assert!(signal);
}
