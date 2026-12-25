use node115_restart_delay::{child::Request, detach::detach, output::Stage, spawn::prepare};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};

fn main() {
    for initial in [0, 1, u64::MAX - 1, u64::MAX] {
        for present in [false, true] {
            let counter = AtomicU64::new(initial);
            let payload: Arc<dyn std::fmt::Debug> = Arc::new(42u32);
            for _ in 0..2 {
                let mut task = prepare::<_, (), ()>(
                    &counter,
                    present.then_some(&payload),
                    Request::restart("x".into()),
                );
                let Stage::Running(req) = &task.stage else {
                    panic!()
                };
                assert_eq!(req, &Request::restart("x".into()));
                assert!(task.waker.is_none());
                for slot in [&task.core_owner, &task.trailer_owner] {
                    assert_eq!(slot.is_some(), present);
                    if let Some(a) = slot {
                        assert!(Arc::ptr_eq(a, &payload));
                    }
                }
                print!(
                    "{} {} {} {} {} {}",
                    initial,
                    present as u8,
                    task.id,
                    counter.load(Relaxed),
                    task.header.load(Relaxed),
                    Arc::strong_count(&payload)
                );
                let _ = detach(&task.header, &mut task.waker, &mut task.stage);
                print!(" {}", task.header.load(Relaxed));
                drop(task);
                println!(" {}", Arc::strong_count(&payload));
            }
        }
    }
}
