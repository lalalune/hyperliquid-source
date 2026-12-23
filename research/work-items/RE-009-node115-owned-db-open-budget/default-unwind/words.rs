use db::{
    family::{FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for n in 1..=64 {
        for success in [false, true] {
            let empty = || RetainedOptions::<(), ()> {
                environment: None,
                primary_cache: None,
                block: None,
            };
            let input = (1..=n)
                .map(|native| FamilyDescriptor {
                    retained: empty(),
                    native,
                    name: format!("family{native}"),
                })
                .collect();
            let mut released = Vec::new();
            let result = catch_unwind(AssertUnwindSafe(|| {
                PreparedFamilies::prepare_with_cleanup(
                    &empty(),
                    input,
                    || success.then_some(n + 1),
                    |word| released.push(word),
                )
            }));
            if success {
                assert!(released.is_empty());
                let opened = result.unwrap().open_database(
                    b"x",
                    || unreachable!(),
                    |_, _, _, _| Err(()),
                    |word| released.push(word),
                );
                assert!(opened.is_err());
            } else {
                assert!(result.is_err());
            }
            assert_eq!(released, (1..=n + usize::from(success)).collect::<Vec<_>>());
        }
    }
    println!("128 raw option traces passed");
}
