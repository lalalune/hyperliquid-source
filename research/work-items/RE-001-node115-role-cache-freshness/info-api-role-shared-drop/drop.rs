// Synthetic owners. The event IDs are allocation offsets, never pointers.
use std::cell::RefCell;
use std::panic::{catch_unwind, resume_unwind};
use std::thread::panicking;

struct Trace {
    events: RefCell<Vec<String>>,
    fault: usize,
    mask: u64,
    label: bool,
    active: bool,
    weak: usize,
}

impl Trace {
    fn emit(&self, event: String) {
        self.events.borrow_mut().push(event);
    }

    fn invoke(&self, offset: usize) {
        self.emit(format!("call{offset:x}"));
        if offset == self.fault {
            resume_unwind(Box::new(()));
        }
    }
}

enum Part {
    Rows,
    Storage,
    Label,
    Field(usize),
    Optional,
    Weak,
}

struct Guard<'a>(&'a Trace, Part);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let t = self.0;
        match self.1 {
            Part::Rows => {
                t.invoke(0x6c0);
                if t.mask > u64::MAX - 17 {
                    t.emit("row-size".into());
                    resume_unwind(Box::new(()));
                }
            }
            Part::Storage if panicking() => {
                t.emit("recover".into());
                if t.mask != 0 && t.mask <= u64::MAX - 17 {
                    let bytes = (t.mask + 1).wrapping_mul(17).wrapping_add(16);
                    if bytes != 0 {
                        t.emit(format!("table{bytes:x}"));
                    }
                }
            }
            Part::Storage if t.mask != 0 && t.mask <= u64::MAX - 17 => {
                let n = t.mask + 1;
                let bytes = n.wrapping_mul(17).wrapping_add(16);
                if bytes != 0 {
                    t.emit(format!("table{bytes:x}"));
                }
            }
            Part::Label if t.label => t.emit("label".into()),
            Part::Field(offset) => t.invoke(offset),
            Part::Optional if t.active => {
                t.emit("aux".into());
                t.invoke(0x40);
            }
            Part::Weak => {
                let remaining = t.weak - 1;
                t.emit(format!("weak{remaining}"));
                if remaining == 0 {
                    t.emit("free".into());
                }
            }
            _ => {}
        }
    }
}

fn release(t: &Trace) {
    use Part::*;
    let owners = [
        Rows,
        Storage,
        Label,
        Field(0x140),
        Field(0x168),
        Field(0x410),
        Optional,
        Field(0x708),
        Field(0xdd8),
        Weak,
    ]
    .map(|p| Guard(t, p));
    drop(owners);
}

fn main() {
    for mask in [0, 3, 63, u64::MAX - 17, u64::MAX - 16] {
        for mode in 0..8 {
            for fault in [0, 0x6c0, 0x140, 0x168, 0x410, 0x40, 0x708, 0xdd8] {
                let t = Trace {
                    events: RefCell::default(),
                    mask,
                    fault,
                    label: mode & 1 != 0,
                    active: mode & 2 != 0,
                    weak: 1 + (mode >> 2),
                };
                // Only inject a single failure. A nested panic would abort.
                if (mask > u64::MAX - 17 && fault != 0) || (fault == 0x40 && !t.active) {
                    continue;
                }
                let failed = catch_unwind(std::panic::AssertUnwindSafe(|| release(&t))).is_err();
                println!(
                    "{mask:x} {mode} {fault:x} {} {}",
                    t.events.borrow().join(","),
                    if failed { "resume" } else { "return" }
                );
            }
        }
    }
}
