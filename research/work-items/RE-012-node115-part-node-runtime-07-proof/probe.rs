use node115_peer_queue::attempt::Attempt;
use std::panic::{catch_unwind, set_hook};

fn main() {
    set_hook(Box::new(|_| {}));
    for mode in 0..=255 {
        let attempt = Attempt::new([192, 0, 2, 1], [mode, 13]);
        let last = i64::MAX - attempt.timeout().as_secs() as i64;
        for start in [i64::MIN, last, last + 1, i64::MAX] {
            for second in [-1, i64::MAX - 946_080_000, i64::MAX - 946_079_999] {
                let calls = std::sync::atomic::AtomicUsize::new(0);
                let result = catch_unwind(|| {
                    attempt.first_poll_with_clock(|| {
                        let prior = calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        match prior + 1 {
                            1 => (start, 999_999_999),
                            2 => (second, 17),
                            _ => panic!("unexpected clock read"),
                        }
                    })
                });
                let output = match result {
                    Ok(poll) => {
                        assert_eq!(poll.flags, [mode, 13]);
                        format!("{} {}", poll.deadline.0, poll.deadline.1)
                    }
                    Err(payload) => {
                        let msg = payload.downcast_ref::<String>().unwrap();
                        assert_eq!(msg, "overflow when adding duration to instant");
                        "panic".to_owned()
                    }
                };
                println!("{mode} {start} {second} {} {output}", calls.into_inner());
            }
        }
    }
}
