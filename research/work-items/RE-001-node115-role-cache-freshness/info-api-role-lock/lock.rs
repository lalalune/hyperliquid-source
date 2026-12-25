// Caller-visible ownership only. The two factory internals are opaque.
use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Owned<'a>(&'a RefCell<Vec<&'static str>>, &'static str);
impl Drop for Owned<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(self.1);
    }
}

struct Profiles<'a> {
    cache: Owned<'a>,
    name: Option<Owned<'a>>,
    context: Owned<'a>,
    write: Owned<'a>,
    read: Owned<'a>,
}

#[inline(never)]
fn metric(label: &str, write: bool) -> String {
    let access = if write { "write" } else { "read" };
    format!("profiled_rw_lock/{label}/acquire_{access}_all")
}

fn construct<'a>(log: &'a RefCell<Vec<&'static str>>, label: &str, fail: &str) -> Profiles<'a> {
    let acquire = |stage, name| {
        if stage == fail {
            std::panic::panic_any(stage);
        }
        Owned(log, name)
    };
    let first = Owned(log, "first");
    let second = Owned(log, "second");
    let cache = Owned(log, "cache");
    let name = (!label.is_empty()).then(|| acquire("copy1", "name"));
    if !label.is_empty() && fail == "copy2" {
        std::panic::panic_any("copy2");
    }
    let context = acquire("context", "context");
    let write = acquire("write", "write");
    // The read factory consumes both inputs. Exclude drops inside that callee.
    let transfer = std::mem::ManuallyDrop::new((first, second));
    std::hint::black_box(&transfer);
    let read = acquire("read", "read");
    std::hint::black_box((&context, &name, &cache));
    Profiles {
        cache,
        name,
        context,
        write,
        read,
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let label = std::env::args().nth(1).unwrap();
    for write in [true, false] {
        println!("{}", metric(&label, write));
    }
    for name in [label.as_str(), ""] {
        for stage in ["copy1", "copy2", "context", "write", "read"] {
            if name.is_empty() && stage.starts_with("copy") {
                continue;
            }
            let log = RefCell::new(Vec::new());
            let result = catch_unwind(AssertUnwindSafe(|| construct(&log, name, stage)));
            match result {
                Ok(p) => panic!(
                    "unexpected success {:?}",
                    (
                        p.cache.1,
                        p.name.is_some(),
                        p.context.1,
                        p.write.1,
                        p.read.1
                    )
                ),
                Err(payload) => assert_eq!(payload.downcast_ref::<&str>(), Some(&stage)),
            }
            println!("{} {} {} resume", name.len(), stage, log.borrow().join(" "));
        }
    }
}
