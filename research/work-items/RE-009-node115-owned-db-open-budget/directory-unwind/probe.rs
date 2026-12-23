use db::{
    family::{FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::{
    fmt, io,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Arc, Mutex},
};

#[derive(Debug)]
struct Payload {
    stage: usize,
    owner: std::sync::Weak<()>,
    events: Arc<Mutex<Vec<(usize, usize)>>>,
}
impl std::error::Error for Payload {}
impl fmt::Display for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.events
            .lock()
            .unwrap()
            .push((100, self.owner.strong_count()));
        if self.stage == 1 {
            panic!("display");
        }
        f.write_str("offline")
    }
}
impl Drop for Payload {
    fn drop(&mut self) {
        self.events
            .lock()
            .unwrap()
            .push((101, self.owner.strong_count()));
        if self.stage == 2 {
            panic!("drop");
        }
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for stage in 0..4 {
        #[cfg(before)]
        if stage != 0 {
            continue;
        }
        let mut failures = 0;
        for n in 1..=64 {
            let owner = Arc::new(());
            let record = || RetainedOptions::<(), ()> {
                environment: Some(owner.clone()),
                primary_cache: None,
                block: None,
            };
            let base = record();
            let input = (1..=n)
                .map(|native| FamilyDescriptor {
                    retained: record(),
                    native,
                    name: format!("cf{native}"),
                })
                .collect();
            let events = Arc::new(Mutex::new(Vec::new()));
            let release = |word| {
                events
                    .lock()
                    .unwrap()
                    .push((word, Arc::strong_count(&owner)))
            };
            let result = catch_unwind(AssertUnwindSafe(|| {
                #[cfg(before)]
                return PreparedFamilies::prepare_at(
                    &base,
                    input,
                    b"db",
                    |_, _, _| panic!("create"),
                    || unreachable!(),
                    release,
                );
                #[cfg(not(before))]
                PreparedFamilies::prepare_at_with_error(
                    &base,
                    input,
                    b"db",
                    |_, _, _| {
                        if stage == 0 {
                            panic!("create");
                        }
                        Err(io::Error::other(Payload {
                            stage,
                            owner: Arc::downgrade(&owner),
                            events: events.clone(),
                        }))
                    },
                    || unreachable!(),
                    release,
                )
            }));
            match result {
                Err(panic) => assert_eq!(
                    panic.downcast_ref::<&str>().copied(),
                    Some(["create", "display", "drop"][stage])
                ),
                Ok(Err(message)) if stage == 3 => {
                    assert_eq!(message, "Failed to create RocksDB directory: `offline`.")
                }
                _ => unreachable!(),
            }
            let mut expected = vec![];
            if stage != 0 {
                expected.extend([(100, 3 + 2 * n), (101, 3 + 2 * n)]);
            }
            expected.extend((1..=n).map(|i| (i, 3 + n - i)));
            if *events.lock().unwrap() != expected || Arc::strong_count(&owner) != 2 {
                failures += 1;
            }
        }
        println!("stage {stage} mismatches {failures}/64");
        assert_eq!(failures, if cfg!(before) { 64 } else { 0 });
    }
}
