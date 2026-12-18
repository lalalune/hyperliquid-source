// MIT. Execute only the authored rlib with inert helper callbacks.
extern crate connect_native;
use std::{
    cell::RefCell,
    io::{self, BufRead},
    panic::{catch_unwind, AssertUnwindSafe},
};
#[derive(Default)]
struct Context {
    base: usize,
    trace: String,
    faults: u64,
    replacement: u64,
}
thread_local! { static CTX: RefCell<Context> = RefCell::new(Context::default()); }
fn event(role: char, p: *mut u8) {
    let fail = CTX.with(|ctx| {
        let mut c = ctx.borrow_mut();
        let offset = p as usize - c.base;
        assert_eq!(
            offset,
            match role {
                'D' | 'R' => 0x90,
                'P' => 0x70,
                'E' => 0x68,
                _ => unreachable!(),
            }
        );
        c.trace.push(role);
        if role == 'D' && c.replacement <= u32::MAX as u64 {
            unsafe { (p.add(0x18) as *mut u32).write(c.replacement as u32) }
        }
        c.faults & (1 << (role as u32 % 32)) != 0
    });
    if fail {
        std::panic::panic_any(role as u8);
    }
}
#[no_mangle]
unsafe extern "C-unwind" fn error_effect(p: *mut u8) {
    let role = CTX.with(|c| {
        if p as usize - c.borrow().base == 0x70 {
            'P'
        } else {
            'E'
        }
    });
    event(role, p);
}
#[no_mangle]
unsafe extern "C-unwind" fn deregister_effect(p: *mut u8) {
    event('D', p)
}
#[no_mangle]
unsafe extern "C-unwind" fn release_effect(p: *mut u8) {
    event('R', p)
}
#[no_mangle]
extern "C" fn close_effect(fd: u32) {
    CTX.with(|c| c.borrow_mut().trace.push_str(&format!("C{fd},")));
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(v.len(), 9);
        let mut words = [0xa5a5a5a5a5a5a5a5u64; 30];
        let p = words.as_mut_ptr().cast::<u8>();
        unsafe {
            for (o, x) in [
                (0xe8, v[0]),
                (0x60, v[1]),
                (0xc0, v[2]),
                (0xbc, v[3]),
                (0x61, 171),
                (0x62, 205),
            ] {
                p.add(o).write(x as u8);
            }
            p.add(0x68).cast::<u64>().write(v[4]);
            p.add(0xb8).cast::<u32>().write(v[5] as u32);
            p.add(0xa8).cast::<u32>().write(v[6] as u32);
        }
        let before = words;
        CTX.with(|c| {
            *c.borrow_mut() = Context {
                base: p as usize,
                trace: String::new(),
                faults: v[7],
                replacement: v[8],
            }
        });
        let result = catch_unwind(AssertUnwindSafe(|| unsafe {
            connect_native::cancel_connect_native(p)
        }));
        let outcome = match result {
            Ok(()) => 0,
            Err(e) => *e.downcast::<u8>().expect("unexpected panic") as u32,
        };
        // Every untouched byte stays identical, including inactive union storage.
        for i in 0..240 {
            if i != 0x61 && i != 0x62 && !(0xa8..0xac).contains(&i) {
                assert_eq!(unsafe { p.add(i).read() }, unsafe {
                    before.as_ptr().cast::<u8>().add(i).read()
                });
            }
        }
        CTX.with(|c| {
            let c = c.borrow();
            println!(
                "{} {} {} {} {}",
                if c.trace.is_empty() { "-" } else { &c.trace },
                unsafe { p.add(0xa8).cast::<u32>().read() },
                unsafe { p.add(0x61).read() },
                unsafe { p.add(0x62).read() },
                outcome
            );
        });
    }
}
