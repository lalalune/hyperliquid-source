use node115_db::owned_db_home::OwnedDbDir;
use std::panic::catch_unwind;
use std::sync::{Arc, Barrier};

fn rejection(path: &str) -> String {
    let Err(error) = catch_unwind(|| OwnedDbDir::new(path.to_owned())) else {
        panic!("accepted {path}");
    };
    *error.downcast::<String>().unwrap()
}

#[test]
fn search_checks_all_offsets_and_uses_the_original_path() {
    for length in [10, 11, 24, 25, 73, 74, 136, 137, 256] {
        for i in 0..=length - 10 {
            let bad = format!("{}checkpoint{}", "c".repeat(i), "t".repeat(length - 10 - i));
            assert_eq!(rejection(&bad), format!("OwnedDbDir invalid dir {bad}"));
            let good = bad.replace("checkpoint", "checkpoinT");
            assert_eq!(OwnedDbDir::new(good.clone()).path(), good);
        }
    }
}

#[test]
fn exact_names_are_exclusive_until_the_final_strong_reference_drops() {
    for path in ["", "db", "DB", "∂/::/δ"] {
        let owner = OwnedDbDir::new(path.into());
        let weak = Arc::downgrade(&owner);
        let second = owner.clone();
        drop(owner);
        assert_eq!(
            rejection(path),
            format!("Singleton already created: {path}")
        );
        let alias = OwnedDbDir::new(format!("{path}/."));
        assert_ne!(alias.path(), second.path());
        drop(second);
        assert!(weak.upgrade().is_none());
        assert_eq!(OwnedDbDir::new(path.into()).path(), path);
    }
}

#[test]
fn two_threads_cannot_acquire_the_same_path() {
    let barrier = Barrier::new(2);
    let path = "/synthetic/db";
    std::thread::scope(|scope| {
        let acquire = || {
            barrier.wait();
            let result = catch_unwind(|| OwnedDbDir::new(path.into()));
            barrier.wait();
            result.is_ok()
        };
        let peer = scope.spawn(acquire);
        assert_ne!(acquire(), peer.join().unwrap());
    });
    assert_eq!(OwnedDbDir::new(path.into()).path(), path);
}
