use node115_owned_frame_send::{Poll, TimedSender, WriteReadiness};
use std::{
    borrow::Cow,
    cell::Cell,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};

// Simulate publication between the first sample and the locked recheck.
struct Publisher(Arc<AtomicU64>, u64);
impl Wake for Publisher {
    fn wake(self: Arc<Self>) {
        unreachable!()
    }
}
impl Drop for Publisher {
    fn drop(&mut self) {
        self.0.store(self.1, SeqCst);
    }
}

#[test]
fn two_samples() {
    for first in [0, 1, 4, 8, 2, 10, 0x80000002u64, 0x80000000, 1 << 63] {
        for second in [0, 5, 8, 2, 10, 0x80000000, 0x8000000a] {
            let first = first | 0xab0000;
            let second = second | 0xcd0000;
            let word = Arc::new(AtomicU64::new(first));
            let old = Waker::from(Arc::new(Publisher(word.clone(), second)));
            let slot = Mutex::new(Some(old));
            let owner = Arc::new(Publisher(Arc::new(AtomicU64::new(0)), 0));
            let current = &Waker::from(owner.clone());
            let (tag, bits, generation) = match WriteReadiness::poll(&word, &slot, current) {
                WriteReadiness::Shutdown => (1, 0, 0),
                WriteReadiness::Pending => (2, 0, 0),
                WriteReadiness::Ready { bits, generation } => (0, bits, generation),
            };
            let changed = Arc::strong_count(&owner) == 3;
            println!(
                "sample {first} {second} {tag} {bits} {generation} {}",
                changed as u8
            );
            assert_eq!(word.load(SeqCst), if changed { second } else { first });
        }
    }
}

#[test]
fn eagain_register_recheck_and_finish() {
    let shared = AtomicU64::new(0x710007);
    let slot = Mutex::new(None);
    let budget = Cell::new(Some(3));
    let mut sender =
        TimedSender::from_selected(Cow::Borrowed(b"x"), |_| || std::task::Poll::Pending).unwrap();
    let mut calls = 0;
    let mut send = |data: &[u8]| {
        calls += 1;
        if calls == 1 {
            Err(io::Error::from_raw_os_error(11))
        } else {
            Ok(data.len())
        }
    };
    let ready = || WriteReadiness::poll(&shared, &slot, Waker::noop());
    assert_eq!(
        sender
            .poll_socket(&mut send, &shared, &budget, &|| unreachable!(), ready)
            .unwrap(),
        Poll::Pending
    );
    assert!(slot.lock().unwrap().take().is_some());
    assert_eq!(shared.load(SeqCst), 0x710005);
    assert_eq!(budget.get(), Some(2));
    shared.store(0x720002, SeqCst);
    assert_eq!(
        sender
            .poll_socket(&mut send, &shared, &budget, &|| unreachable!(), ready)
            .unwrap(),
        Poll::Complete
    );
    assert_eq!(budget.get(), Some(1));
    assert!(slot.lock().unwrap().is_none());
    assert_eq!(calls, 2);
    assert_eq!(sender.charged(), 6);
}
