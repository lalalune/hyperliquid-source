use node115_owned_frame_send::*;
use std::sync::Mutex;

fn driver(elapsed: u64) -> Mutex<TimerDriver> {
    Mutex::new(TimerDriver {
        queue: TimerQueue::new(elapsed),
        cached_tick: 0,
    })
}

#[test]
fn move_live() {
    for (elapsed, old, level, slot) in [
        (0, 63, 0, 63),
        (63, 65, 1, 1),
        (0, 128, 1, 2),
        (0, 4096, 2, 1),
        (0, 1 << 18, 3, 1),
        (0, 1 << 24, 4, 1),
        (0, 1 << 30, 5, 1),
        (0, 1 << 40, 5, 0),
    ] {
        for count in [1, 3] {
            for index in 0..count {
                let d = driver(elapsed);
                let mut ids = vec![];
                for i in 0..count {
                    let mut e = TimerRecord::new(old, None);
                    e.result = i + 1;
                    ids.push(e.track());
                    arm_timer(&d, e, old, false, &|| {});
                }
                let id = &ids[index as usize];
                assert!(
                    rearm_timer(&d, id, elapsed + 1, false, &|| {})
                        .unwrap()
                        .is_none()
                );
                let mut g = d.lock().unwrap();
                let q = &mut g.queue;
                let left = q
                    .slot(level, slot)
                    .iter()
                    .fold(0, |n, e| n * 10 + e.result as u32);
                let first = q.poll_due(elapsed + 1).unwrap().unwrap();
                let next = q.next_expiry().unwrap().is_some();
                println!(
                    "moverow {elapsed} {old} {level} {slot} {count} {index} {left} {} {}",
                    first.result, next as u8
                );
                assert_eq!(first.result, index + 1);
                assert_eq!(next, count > 1);
                drop(g);
                assert!(rearm_timer(&d, id, 100, false, &|| panic!()).is_err());
            }
        }
    }
}

#[test]
fn pending_and_cascade() {
    for index in 0..3 {
        let d = driver(63);
        let mut ids = vec![];
        for i in 0..4 {
            let mut e = TimerRecord::new(65, None);
            e.result = i;
            ids.push(e.track());
            arm_timer(&d, e, 65, false, &|| {});
        }
        let mut g = d.lock().unwrap();
        assert!(g.queue.poll_due(64).unwrap().is_none());
        assert_eq!(g.queue.poll_due(65).unwrap().unwrap().result, 0);
        drop(g);
        for i in [index, (index + 1) % 3, (index + 2) % 3] {
            let id = &ids[i + 1];
            assert!(rearm_timer(&d, id, 80, false, &|| {}).unwrap().is_none());
            assert_eq!(
                d.lock().unwrap().queue.next_expiry().unwrap().unwrap().tick,
                if i == (index + 2) % 3 { 80 } else { 65 }
            );
            let done = rearm_timer(&d, id, 65, false, &|| panic!())
                .unwrap()
                .unwrap();
            assert_eq!((done.state, done.registered), (u64::MAX, 65));
        }
        assert!(d.lock().unwrap().queue.next_expiry().unwrap().is_none());
    }
}
