// SPDX-License-Identifier: MIT
use std::sync::atomic::{AtomicUsize, Ordering};
static CALLS: AtomicUsize = AtomicUsize::new(0);

fn initialize() -> String {
    CALLS.fetch_add(1, Ordering::SeqCst);
    #[cfg(poison)]
    panic!("test initializer");
    #[cfg(not(poison))]
    String::new()
}

fn main() {
    let keep = [1; 20];
    let stale = [2; 20];
    let mut s = State {
        before: [0; 0xd0],
        profiles: L1Map::Small(VecDeque::new()),
        middle: [0; 0x90],
        jailed: BTreeSet::new(),
        after: [0; 0x50],
        retired: L1Map::Large([(keep, [0; 4])].into()),
    };
    restore(&mut s);
    s.jailed.insert(keep);
    restore(&mut s);
    assert_eq!(s.jailed, [keep].into());
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    #[cfg(poison)]
    std::panic::set_hook(Box::new(|_| {}));
    for _ in 0..2 {
        s.jailed.insert(stale);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| restore(&mut s)));
        assert_eq!(res.is_err(), cfg!(poison));
        assert_eq!(s.jailed.contains(&stale), cfg!(poison));
        assert!(s.jailed.contains(&keep));
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    }
    println!("Empty and all-retired skipped initialization. Two stale passes, one initializer. Poison {}", cfg!(poison));
}
