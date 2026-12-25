include!("../../../../src/node115-restart-delay/comparison/receive.rs");

use std::cell::RefCell;
use std::panic::{catch_unwind, set_hook};

thread_local! {
    static EVENTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}
#[unsafe(export_name = "release")]
extern "C" fn record(data: *mut u8, capacity: usize, flags: u32) {
    EVENTS.with_borrow_mut(|v| v.extend([data.addr(), capacity, flags as usize]));
}
unsafe fn fallback(_: &Task) {
    EVENTS.with_borrow_mut(|v| v.push(99));
}
unsafe fn fail(t: &Task) {
    unsafe { fallback(t) }
    panic!("synthetic unwind");
}
fn main() {
    set_hook(Box::new(|_| {}));
    let tags = [0, 1, 2, 3, 4, 255];
    for outer in tags {
        for middle in tags {
            for inner in tags {
                for mask in 0..8 {
                    for state in [0xcc, 0x84, 0xcd, u64::MAX] {
                        for unwind in [false, true] {
                            let mut table = [fail as unsafe fn(&Task); 5];
                            if !unwind {
                                table[4] = fallback;
                            }
                            let task = Task {
                                state: AtomicU64::new(state),
                                unknown: 0,
                                table: &table,
                            };
                            let buffer = |bit: usize| Buffer {
                                capacity: if mask & bit != 0 { bit * 10 } else { 0 },
                                data: std::ptr::without_provenance_mut(bit),
                                length: 0,
                            };
                            let frame = Receive {
                                initial: buffer(1),
                                retained: buffer(2),
                                nested: buffer(4),
                                gap18: 0,
                                gap38: [0; 2],
                                gap60: [0; 5],
                                task: &task,
                                inner,
                                gap91: [0; 7],
                                middle,
                                gap99: [0; 7],
                                outer,
                            };
                            let result = catch_unwind(|| unsafe { drop_receive(&frame) });
                            let events = EVENTS.with_borrow_mut(std::mem::take);
                            println!(
                                "{} {} {:?}",
                                task.state.load(Ordering::Relaxed),
                                result.is_err() as u8,
                                events
                            );
                        }
                    }
                }
            }
        }
    }
}
