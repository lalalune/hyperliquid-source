use node115_claim_rewards::LedgerBackend;
use std::panic::{AssertUnwindSafe, catch_unwind};

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for name in ["", "日", "a/b", "z\0z"] {
        for active in [false, true] {
            for fail in [false, true] {
                for fd in 0..64 {
                    let mut b = LedgerBackend::prepare(name.into(), |_| Ok::<_, ()>(()), || 1.);
                    if active {
                        b.buffer = Some((vec![9, 8], true, 91));
                    }
                    let mut trace = String::new();
                    let failed = catch_unwind(AssertUnwindSafe(|| {
                        b.buffer_mut(|path, options| {
                            assert_eq!(path, name);
                            trace = options.iter().map(|x| format!("{x:02x}")).collect();
                            if fail { Err("error") } else { Ok(fd) }
                        });
                    }))
                    .is_err();
                    assert_eq!(b.name, name);
                    assert!(b.last_flush.is_none());
                    match b.buffer {
                        None => println!("{trace} {}", failed as u8),
                        Some((v, flag, file)) => {
                            assert!(!failed);
                            println!("{trace} {} {} {} {file}", v.capacity(), v.len(), flag as u8);
                        }
                    }
                }
            }
        }
    }
}
