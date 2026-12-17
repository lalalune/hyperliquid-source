// MIT. Native ownership/unwind exercise; helpers are contracts, not node code.
#[path = "native.rs"]
mod native;
use std::cell::RefCell;
use std::io::{self, BufRead};
use std::sync::atomic::{AtomicU64, Ordering};
thread_local! { static TEST: RefCell<(usize,u64,Vec<u8>,u64)> = const { RefCell::new((0,0,Vec::new(),0)) }; }
fn event(c: u8, p: *mut u8, offset: usize) {
    let fault = TEST.with(|v| {
        let mut v = v.borrow_mut();
        assert_eq!(p as usize, v.0 + offset);
        v.2.push(c);
        v.1 & (1 << (c % 32)) != 0
    });
    if fault {
        std::panic::panic_any(c as u64);
    }
}
macro_rules! helper {
    ($name:ident, $c:expr, $offset:expr) => {
        #[no_mangle]
        unsafe extern "C-unwind" fn $name(p: *mut u8) {
            event($c, p, $offset);
        }
    };
}
helper!(connect, b'C', 0x188);
helper!(send, b'S', 0x1b0);
helper!(header, b'H', 0x208);
helper!(body, b'B', 0x240);
helper!(stream, b'X', 0xd8);
helper!(timer, b'T', 0x1b0);
helper!(driver_a, b'A', 0x1a8);
helper!(driver_d, b'D', 0x1a8);
#[no_mangle]
unsafe extern "C" fn release(p: usize, capacity: usize, flags: usize) {
    TEST.with(|v| {
        let mut v = v.borrow_mut();
        assert_eq!((p, capacity, flags), (0x12345678, v.3 as usize, 0));
        v.2.push(b'F');
    });
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let mut bytes = [0u8; 0x500];
        let references = AtomicU64::new(v[4]);
        bytes[0x17e] = v[0] as u8;
        bytes[0x17c] = 171;
        bytes[0x201] = 205;
        let mut put = |off: usize, n: u64| bytes[off..off + 8].copy_from_slice(&n.to_le_bytes());
        match v[0] {
            4 => {
                put(0x198, v[5]);
                put(0x1a0, 0x12345678);
                bytes[0x4d8] = v[1] as u8;
            }
            5 => {
                put(0x218, v[5]);
                put(0x220, 0x12345678);
                bytes[0x401] = v[1] as u8;
                bytes[0x200] = v[2] as u8;
            }
            6 => {
                put(0x1a8, &references as *const AtomicU64 as u64);
                bytes[0x218] = v[1] as u8;
                bytes[0x210] = v[2] as u8;
                bytes[0x1a0] = v[3] as u8;
            }
            _ => (),
        }
        TEST.with(|t| *t.borrow_mut() = (bytes.as_ptr() as usize, v[6], Vec::new(), v[5]));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            native::cancel_native(bytes.as_mut_ptr())
        }));
        let outcome = match result {
            Ok(()) => 0,
            Err(x) => *x.downcast_ref::<u64>().unwrap(),
        };
        let trace = TEST.with(|t| String::from_utf8(t.borrow().2.clone()).unwrap());
        println!(
            "{} {} {} {} {}",
            if trace.is_empty() { "-" } else { &trace },
            references.load(Ordering::Relaxed),
            bytes[0x17c],
            bytes[0x201],
            outcome
        );
    }
}
