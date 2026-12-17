use node115_owned_frame_send::*;
use std::{
    borrow::Cow,
    cell::Cell,
    io::{self, Write},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Wake, Waker},
    time::Duration,
};

struct Stall;
impl Write for Stall {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        unreachable!()
    }
}
struct Count(AtomicUsize);
impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(10, SeqCst);
    }
}
struct OnRelease(Weak<Mutex<TimerRecord>>);
impl Wake for OnRelease {
    fn wake(self: Arc<Self>) {
        unreachable!()
    }
}
impl Drop for OnRelease {
    fn drop(&mut self) {
        if let Some(t) = self.0.upgrade() {
            let notify = t.try_lock().unwrap().fire();
            if let Some(w) = notify {
                w.wake()
            }
        }
    }
}

#[test]
fn entry_cases() {
    for units in [0, 1, 2] {
        for (nanos, shutdown) in [
            (999_999_999, 0),
            (1_000_000_000, 0),
            (0, 1),
            (1_000_000_000, 1),
        ] {
            for (tick, status, race) in [
                (7, 0, false),
                (u64::MAX - 1, 1, false),
                (u64::MAX, 0, false),
                (u64::MAX, 1, false),
                (7, 0, true),
            ] {
                let t = Arc::new(Mutex::new(TimerRecord::new(7, None)));
                {
                    let mut g = t.lock().unwrap();
                    g.state = tick;
                    g.result = status;
                    if race {
                        g.waker = Some(Waker::from(Arc::new(OnRelease(Arc::downgrade(&t)))));
                    }
                }
                let count = Arc::new(Count(AtomicUsize::new(0)));
                let current = Waker::from(count.clone());
                let budget = Cell::new(Some(units));
                let yields = Cell::new(0);
                let init = Cell::new(0);
                let mut sender = TimedSender::from_selected(
                    Cow::Borrowed(b"x"),
                    chunk_deadlines(
                        Duration::from_millis(7),
                        || Duration::ZERO,
                        |_, deadline| {
                            lazy_timer(deadline, Duration::ZERO, |due| {
                                init.set(due);
                                || TimerRecord::poll_entry(&t, &current, nanos, shutdown)
                            })
                        },
                    ),
                )
                .unwrap();
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    sender.poll_cooperative(&mut Stall, &budget, &|| yields.set(yields.get() + 1))
                }));
                let route = match result {
                    Ok(Ok(Poll::Pending)) => 0,
                    Ok(Err(e)) if e.kind() == io::ErrorKind::TimedOut => 1,
                    Err(payload) => {
                        let msg = payload
                            .downcast_ref::<&str>()
                            .copied()
                            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                            .unwrap();
                        match msg {
                            "timers disabled" => 2,
                            "timer driver shutting down" => 3,
                            "timer failed with status 1" => 4,
                            _ => panic!("{msg}"),
                        }
                    }
                    other => panic!("{other:?}"),
                };
                let g = t.lock().unwrap();
                let saved = g.waker.as_ref().is_some_and(|w| w.will_wake(&current));
                assert_eq!(sender.charged(), 6);
                println!(
                    "entryrow {units} {nanos} {shutdown} {tick} {status} {} {route} {} {} {} {} {} {} {}",
                    race as u8,
                    init.get(),
                    budget.get().unwrap(),
                    yields.get(),
                    saved as u8,
                    count.0.load(SeqCst),
                    sender.is_released() as u8,
                    g.state
                );
            }
        }
    }
}

#[test]
fn replace_then_expire_on_resume() {
    let t = Mutex::new(TimerRecord::new(7, None));
    let a = Arc::new(Count(AtomicUsize::new(0)));
    let b = Arc::new(Count(AtomicUsize::new(0)));
    let w = [Waker::from(a.clone()), Waker::from(b.clone())];
    let task = Cell::new(0);
    let init = Cell::new(0);
    let mut sender = TimedSender::from_selected(Cow::Borrowed(b"x"), |_| {
        lazy_timer(Duration::from_millis(7), Duration::ZERO, |_| {
            init.set(init.get() + 1);
            || TimerRecord::poll_entry(&t, &w[task.get()], 0, 0)
        })
    })
    .unwrap();
    for i in 0..2 {
        task.set(i);
        assert_eq!(sender.poll(&mut Stall).unwrap(), Poll::Pending);
    }
    let wake = t.lock().unwrap().fire().unwrap();
    wake.wake();
    assert_eq!((a.0.load(SeqCst), b.0.load(SeqCst)), (0, 1));
    assert_eq!(
        sender.poll(&mut Stall).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!((init.get(), sender.charged()), (1, 6));
    assert!(sender.is_released());
}
