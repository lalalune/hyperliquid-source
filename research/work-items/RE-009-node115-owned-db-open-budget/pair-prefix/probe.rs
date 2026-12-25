use std::{cell::RefCell, collections::BTreeMap, panic::catch_unwind};
thread_local! {
    static EVENTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}
struct Owner(usize);
impl Drop for Owner {
    fn drop(&mut self) {
        EVENTS.with(|v| v.borrow_mut().push(self.0));
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for n in [0, 1, 2, 11, 12, 20, 21, 32, 64, 129, 257] {
        for stop in 0..=n {
            let words: BTreeMap<_, _> = (0..n)
                .rev()
                .map(|i| {
                    (
                        if i == 0 {
                            String::new()
                        } else {
                            format!("é{i:04}")
                        },
                        i + 1,
                    )
                })
                .collect();
            let outcome = catch_unwind(|| {
                db::family::wrap_families(words, |word| {
                    if word == stop + 1 {
                        panic!("synthetic stop");
                    }
                    Owner(word)
                })
            });
            print!("{n} {stop} {}", outcome.is_err() as u8);
            drop(outcome);
            EVENTS.with(|v| {
                for h in v.borrow_mut().drain(..) {
                    print!(" {h}");
                }
            });
            println!();
        }
    }
}
