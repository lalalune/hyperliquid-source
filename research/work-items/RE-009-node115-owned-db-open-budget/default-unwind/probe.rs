use db::{
    family::{FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::{
    cell::RefCell,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Arc, Weak},
};

struct Native<'a> {
    index: usize,
    cache: Weak<()>,
    events: &'a RefCell<Vec<(usize, usize)>>,
}

impl Drop for Native<'_> {
    fn drop(&mut self) {
        self.events
            .borrow_mut()
            .push((self.index, self.cache.strong_count()));
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut failures = 0;
    for n in 1..=64 {
        for width in 1..=3 {
            let events = RefCell::new(Vec::new());
            let shared = Arc::new(());
            let record = || RetainedOptions {
                environment: Some(shared.clone()),
                primary_cache: (width >= 2).then(|| shared.clone()),
                block: (width == 3).then(|| Some(shared.clone())),
            };
            let base = record();
            let input = (0..n)
                .map(|index| FamilyDescriptor {
                    name: if index % 2 == 0 { "defaulT" } else { "x\0" }.into(),
                    native: Native {
                        index,
                        cache: Arc::downgrade(&shared),
                        events: &events,
                    },
                    retained: record(),
                })
                .collect();
            let result = catch_unwind(AssertUnwindSafe(|| {
                PreparedFamilies::prepare(&base, input, || None)
            }));
            assert!(result.is_err());
            let expected: Vec<_> = (0..n).map(|i| (i, 1 + width * (2 + 2 * n - i))).collect();
            if *events.borrow() != expected {
                if failures == 0 {
                    println!(
                        "n={n} width={width} got {:?} expected {expected:?}",
                        events.borrow()
                    );
                }
                failures += 1;
            }
            assert_eq!(Arc::strong_count(&shared), 1 + width);
        }
    }
    println!("192 default creation failures, {failures} mismatched traces");
    assert_eq!(failures, 0);
}
