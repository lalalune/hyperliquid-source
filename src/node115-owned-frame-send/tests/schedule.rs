use node115_owned_frame_send::*;
use std::{
    borrow::Cow,
    cell::Cell,
    io::{self, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Wake, Waker},
    time::Duration,
};

struct Spy(Arc<Mutex<TimerDriver>>, AtomicUsize);
impl Wake for Spy {
    fn wake(self: Arc<Self>) {
        assert!(self.0.try_lock().is_ok());
        self.1.fetch_add(1, SeqCst);
    }
}
fn driver(cache: u64) -> Arc<Mutex<TimerDriver>> {
    Arc::new(Mutex::new(TimerDriver {
        queue: TimerQueue::new(63),
        cached_tick: cache,
    }))
}

#[test]
fn arm_cases() {
    for cache in [0, 64, 65, 66] {
        for tick in [62, 63, 64, 65] {
            for shutdown in [false, true] {
                for (old, busy) in [(u64::MAX, 0), (12, 0), (12, 1)] {
                    let d = driver(cache);
                    let spy = Arc::new(Spy(d.clone(), AtomicUsize::new(0)));
                    let mut t = TimerRecord::new(old, Some(Waker::from(spy.clone())));
                    t.registered = 9;
                    t.result = 7;
                    t.wake_state = busy;
                    let signals = Cell::new(0);
                    let returned = arm_timer(&d, t, tick, shutdown, &|| {
                        assert!(d.try_lock().is_err());
                        signals.set(signals.get() + 1);
                    });
                    {
                        let g = d.lock().unwrap();
                        assert_eq!(g.cached_tick, cache);
                        let bucket = g.queue.slot(1, 1);
                        assert_eq!(bucket.len(), usize::from(returned.is_none()));
                        let t = returned.as_ref().unwrap_or_else(|| bucket.front().unwrap());
                        println!(
                            "armrow {cache} {tick} {} {old} {busy} {} {} {} {} {} {} {} {}",
                            shutdown as u8,
                            returned.is_some() as u8,
                            t.registered,
                            t.state,
                            t.result,
                            t.wake_state,
                            t.waker.is_some() as u8,
                            spy.1.load(SeqCst),
                            signals.get()
                        );
                    }
                    if returned.is_none() {
                        let mut done = vec![];
                        process_timers(&d, tick, &mut done).unwrap();
                        assert_eq!(done.len(), 1);
                        assert_eq!(done[0].result, 0);
                        assert_eq!(spy.1.load(SeqCst), usize::from(busy == 0));
                    }
                }
            }
        }
    }
}

struct Stall;
impl Write for Stall {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        unreachable!()
    }
}

#[test]
fn expiry_before_task_registration() {
    for tick in [63, 65] {
        let d = driver(0);
        let signals = Cell::new(0);
        let mut sender = TimedSender::from_selected(
            Cow::Borrowed(b"x"),
            chunk_deadlines(
                Duration::from_millis(tick),
                || Duration::ZERO,
                |_, deadline| {
                    lazy_timer(deadline, Duration::ZERO, |due| {
                        let mut t = TimerRecord::new(u64::MAX, None);
                        t.registered = 0;
                        let entry =
                            arm_timer(&d, t, due, false, &|| signals.set(signals.get() + 1))
                                .unwrap_or_else(|| {
                                    let mut done = vec![];
                                    process_timers(&d, due, &mut done).unwrap();
                                    done.pop().unwrap()
                                });
                        let timer = Mutex::new(entry);
                        move || TimerRecord::poll_entry(&timer, Waker::noop(), 0, 0)
                    })
                },
            ),
        )
        .unwrap();
        let budget = Cell::new(Some(1));
        let err = sender
            .poll_cooperative(&mut Stall, &budget, &|| unreachable!())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(signals.get(), i32::from(tick > 63));
        assert_eq!(budget.get(), Some(0));
    }
}
