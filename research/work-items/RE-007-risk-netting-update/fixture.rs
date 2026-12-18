// Instrument the same transition with a local sink. Do not inspect the
// uninitialized 68 bytes of a rejected result, even for mode 2 inputs.
use super::*;
use std::cell::{Cell, RefCell};
use std::io::{self, BufRead};
use std::panic::{catch_unwind, AssertUnwindSafe};

thread_local! {
    static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    static SUCCESS: Cell<bool> = const { Cell::new(false) };
}
pub(super) fn record(site: Site) {
    EVENTS.with_borrow_mut(|v| {
        v.push(match site {
            Site::Balance => "balance",
            Site::Position => "position",
            Site::Change => "change",
            Site::Notional => "notional",
        })
    })
}
pub(super) fn success() {
    SUCCESS.set(true)
}

pub(super) fn run() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Position>(), 64);
    assert_eq!(size_of::<Output>(), 72);
    assert_eq!(offset_of!(Position, mark), 32);
    assert_eq!(offset_of!(Position, clear), 40);
    assert_eq!(offset_of!(Success, balance), 64);
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split_whitespace();
        macro_rules! read {
            () => {
                parts.next().unwrap().parse().unwrap()
            };
        }
        let mut p = Position {
            mode: read!(),
            divisor: read!(),
            acc: read!(),
            size: read!(),
            opaque: read!(),
            mark: read!(),
            clear: read!(),
            rest: [read!(), read!()],
        };
        let price: i64 = read!();
        let args = (read!(), read!(), read!(), read!());
        assert!(parts.next().is_none());
        SUCCESS.set(false);
        let outcome = catch_unwind(AssertUnwindSafe(|| unsafe {
            update(&mut p, price as u64, args.0, args.1, args.2, args.3)
        }));
        let (kind, cash) = match outcome {
            Ok(out) if SUCCESS.get() => {
                // success() is called only by the full initializer.
                let got = unsafe { out.full };
                assert_eq!(got.position, p);
                ("ok", got.balance.to_string())
            }
            Ok(out) => {
                assert_eq!(unsafe { out.tag }, 2);
                ("err", "None".into())
            }
            Err(e) => {
                let message = e
                    .downcast_ref::<String>()
                    .map(|s| s.as_str())
                    .or_else(|| e.downcast_ref::<&str>().copied())
                    .unwrap();
                if message.contains("divide by zero") && p.divisor == 0 {
                    ("div-zero", "None".into())
                } else {
                    assert!(message.contains("TryFromIntError"));
                    ("conversion", "None".into())
                }
            }
        };
        println!(
            "{kind}|{cash}|{},{},{},{},{},{},{},{},{}|{}",
            p.mode,
            p.divisor,
            p.acc,
            p.size,
            p.opaque,
            p.mark,
            p.clear,
            p.rest[0],
            p.rest[1],
            EVENTS.take().join(",")
        );
    }
}
