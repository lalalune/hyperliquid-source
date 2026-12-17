thread_local! {
    static RELEASED: RefCell<Vec<(usize,bool)>> = const { RefCell::new(Vec::new()) };
}
pub(super) fn observe(address: usize, error: bool) {
    RELEASED.with_borrow_mut(|r| r.push((address, error)));
}

#[test]
fn reply_branch_and_pointer() {
    for (mut value, error) in [
        (Reply::Other([0; 7]), false),
        (Reply::Ok, false),
        (Reply::Err(Error::Disabled), true),
    ] {
        RELEASED.take();
        let base = &mut value as *mut Reply as usize;
        release(&mut value);
        assert_eq!(
            RELEASED.take(),
            [(base + if error { 16 } else { 0 }, error)]
        );
    }
}

thread_local! {
    static FAILURE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
fn checkpoint(i: u64) {
    if FAILURE.get() == i {
        panic!("synthetic timer failure");
    }
}

#[test]
fn unwind_reply_lifetime() {
    for branch in 0..3 {
        for stage in 1..=3 {
            take();
            RELEASED.take();
            FAILURE.set(stage);
            let failed = std::panic::catch_unwind(|| {
                let m = nested(sample(1));
                match branch {
                    0 => central(&mut state::<false>(), &USER, &m.inner),
                    1 => direct(&m, &USER, &mut state::<false>()),
                    _ => timed(&mut state::<true>(), 0, 1, &m.inner, &USER),
                }
            });
            FAILURE.set(0);
            assert!(failed.is_err());
            let released = RELEASED.take();
            assert_eq!(released.len(), usize::from(stage != 1));
            assert!(released.iter().all(|(_, error)| !error));
        }
    }
}
