use node115_owned_frame_send::*;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Wake, Waker};
use std::time::Duration;

struct Probe {
    id: usize,
    driver: Weak<Mutex<TimerDriver>>,
    events: Arc<Mutex<Vec<(usize, u64)>>>,
}
impl Wake for Probe {
    fn wake(self: Arc<Self>) {
        let driver = self.driver.upgrade().unwrap();
        let guard = driver.try_lock().expect("wake under lock");
        self.events
            .lock()
            .unwrap()
            .push((self.id, guard.cached_tick));
    }
}

#[test]
fn park_through_wake() {
    for count in [0, 1, 30, 31, 32, 33, 63, 64, 65, 97] {
        for future in [false, true] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let driver = Arc::new(Mutex::new(TimerDriver {
                queue: TimerQueue::new(63),
                cached_tick: 0,
            }));
            let mut g = driver.lock().unwrap();
            for id in 0..count {
                let w = Waker::from(Arc::new(Probe {
                    id,
                    driver: Arc::downgrade(&driver),
                    events: events.clone(),
                }));
                g.queue.place(1, 1, TimerRecord::new(64, Some(w)));
            }
            if future {
                g.queue.place(1, 1, TimerRecord::new(72, None));
            }
            let next = g.queue.next_expiry().unwrap().map(|e| e.tick);
            let mut cache = 0;
            let mut clock = [63, 66].into_iter();
            drop(g);
            let tick = park_timer(
                &mut cache,
                next,
                None,
                || clock.next().map(Duration::from_millis),
                |timeout| {
                    park_io(
                        timeout,
                        &mut false,
                        |ms| {
                            assert_eq!(ms, if next.is_some() { 1 } else { -1 });
                            Ok(&[])
                        },
                        |_| unreachable!(),
                        |_, _| unreachable!(),
                        &[],
                        |_| unreachable!(),
                    )
                },
            )
            .unwrap();
            driver.lock().unwrap().cached_tick = cache;
            let mut done = Vec::new();
            process_timers(&driver, tick, &mut done).unwrap();
            let g = driver.lock().unwrap();
            assert_eq!(done.len(), count);
            assert!(
                done.iter()
                    .all(|e| e.state == u64::MAX && e.waker.is_none())
            );
            let log = events.lock().unwrap();
            assert_eq!(log.len(), count);
            let mut row = format!(
                "batchrow {count} {} {cache} {} {}",
                future as u8,
                g.cached_tick,
                g.queue.elapsed()
            );
            for (id, seen) in log.iter() {
                row.push_str(&format!(" {id} {seen}"));
            }
            println!("{row}");
        }
    }
}

#[test]
fn registration_interlock() {
    for old in 0..4 {
        for present in [false, true] {
            for fired in [false, true] {
                let mut entry = TimerRecord::new(
                    if fired { u64::MAX } else { u64::MAX - 1 },
                    present.then(|| Waker::noop().clone()),
                );
                entry.result = 9;
                entry.wake_state = old;
                let taken = entry.fire().is_some();
                println!(
                    "firingrow {old} {} {} {} {} {} {} {}",
                    present as u8,
                    fired as u8,
                    entry.state,
                    entry.result,
                    entry.wake_state,
                    entry.waker.is_some() as u8,
                    taken as u8
                );
            }
        }
    }
    let d = Mutex::new(TimerDriver {
        queue: TimerQueue::new(80),
        cached_tick: 7,
    });
    process_timers(&d, 1, &mut Vec::new()).unwrap();
    assert_eq!(d.lock().unwrap().queue.elapsed(), 80);
}
