//! Layout and ownership probe for the two #115 client-block launch sites.
//! The service and the three destructors are opaque. This object is never linked.
#![cfg_attr(not(test), no_main)]

#[cfg(not(test))]
use std::hint::black_box;

macro_rules! owned {
    ($name:ident, $words:expr, $tag:literal) => {
        #[repr(C)]
        struct $name([u64; $words]);

        impl Drop for $name {
            #[inline(never)]
            fn drop(&mut self) {
                #[cfg(test)]
                record($tag);
                #[cfg(not(test))]
                {
                    // Keep each opaque release distinct and potentially unwinding.
                    black_box((self, $tag));
                    if black_box(false) {
                        panic!()
                    }
                }
            }
        }
    };
}

owned!(Worker, 216, 0);
owned!(Receiver, 4, 1);
owned!(Output, 5, 2);

#[cfg(not(test))]
extern "Rust" {
    fn run(worker: &mut Worker, selector: u32, input: Receiver, output: Output, round: u64);
}

#[no_mangle]
fn boxed(
    mut worker: Worker,
    input: Receiver,
    output: Output,
    round: u64,
    selector: u32,
) -> Box<dyn FnOnce() + Send> {
    Box::new(move || unsafe { run(&mut worker, selector, input, output, round) })
}

#[cfg(test)]
thread_local! {
    static EVENTS: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn record(event: u8) {
    EVENTS.with_borrow_mut(|events| events.push(event));
}

#[cfg(test)]
unsafe fn run(worker: &mut Worker, selector: u32, input: Receiver, output: Output, round: u64) {
    assert_eq!(worker.0, [13; 216]);
    assert_eq!(input.0, [17; 4]);
    assert_eq!(output.0, [19; 5]);
    assert_eq!(round, u64::MAX - 1);
    record(3);
    if selector == u32::MAX {
        panic!("service unwind")
    }
    assert_eq!(selector, 0);
    drop((input, output));
}

#[test]
fn ownership() {
    let task = |selector| {
        boxed(
            Worker([13; 216]),
            Receiver([17; 4]),
            Output([19; 5]),
            u64::MAX - 1,
            selector,
        )
    };
    let events = || EVENTS.take();
    let abandoned = task(0);
    assert_eq!(std::mem::size_of_val(&*abandoned), 0x718);
    assert_eq!(std::mem::align_of_val(&*abandoned), 8);
    drop(abandoned);
    assert_eq!(events(), [0, 1, 2]);
    task(0)();
    assert_eq!(events(), [3, 1, 2, 0]);
    let error = std::panic::catch_unwind(|| task(u32::MAX)()).unwrap_err();
    assert_eq!(error.downcast_ref::<&str>(), Some(&"service unwind"));
    assert_eq!(events(), [3, 2, 1, 0]);
}
