use node115_owned_frame_send::{Poll, TimedSender, WriteDriver, WriteReadiness};
use std::{
    borrow::Cow,
    cell::Cell,
    io,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};

#[derive(Default)]
struct Count(AtomicU64);
impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, SeqCst);
    }
}
#[test]
fn notification_cases() {
    for old in [0, 5, 10, 0xff0001, 0x7fff003f, 0x80000002, u64::MAX] {
        for event in 0..=64u8 {
            let count = Arc::new(Count::default());
            let waker = Waker::from(count.clone());
            let driver = WriteDriver::default();
            assert!(matches!(driver.poll(&waker), WriteReadiness::Pending));
            driver.shared.store(old, SeqCst);
            if event == 64 {
                driver.shutdown()
            } else {
                driver.publish(event)
            }
            let word = driver.shared.load(SeqCst);
            let calls = count.0.load(SeqCst);
            let held = Arc::strong_count(&count) - 2;
            driver.shutdown();
            assert_eq!(count.0.load(SeqCst), 1);
            println!("notify {old} {event} {word} {calls} {held}");
        }
    }
}
struct Rearm(Weak<WriteDriver>);
impl Wake for Rearm {
    fn wake(self: Arc<Self>) {
        let driver = self.0.upgrade().unwrap();
        assert_eq!(driver.shared.swap(0, SeqCst), 0x10002);
        assert!(matches!(
            driver.poll(Waker::noop()),
            WriteReadiness::Pending
        ));
    }
}
#[test]
fn callback_can_reenter() {
    let driver = Arc::new(WriteDriver::default());
    let waker = Waker::from(Arc::new(Rearm(Arc::downgrade(&driver))));
    assert!(matches!(driver.poll(&waker), WriteReadiness::Pending));
    driver.publish(2);
}
#[test]
fn stale_eagain_and_shutdown() {
    for shutdown in [false, true] {
        let driver = WriteDriver::default();
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let budget = Cell::new(Some(3));
        let mut sender =
            TimedSender::from_selected(Cow::Borrowed(b"x"), |_| || std::task::Poll::Pending)
                .unwrap();
        let mut calls = 0;
        let mut send = |data: &[u8]| {
            calls += 1;
            if calls == 1 {
                driver.publish(1);
                Err(io::Error::from_raw_os_error(11))
            } else {
                Ok(data.len())
            }
        };
        assert_eq!(
            driver
                .drive(&mut sender, &mut send, &budget, &|| unreachable!(), &waker)
                .unwrap(),
            Poll::Pending
        );
        driver.publish(1);
        assert_eq!(count.0.load(SeqCst), 0);
        if shutdown {
            driver.shutdown()
        } else {
            driver.publish(2)
        }
        assert_eq!(count.0.load(SeqCst), 1);
        let result = driver.drive(&mut sender, &mut send, &budget, &|| unreachable!(), &waker);
        if shutdown {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other);
            assert_eq!(calls, 0);
        } else {
            assert_eq!(result.unwrap(), Poll::Complete);
            assert_eq!(calls, 2);
            assert_eq!(driver.shared.load(SeqCst), 0x30003);
        }
        assert_eq!(sender.charged(), 6);
    }
}
