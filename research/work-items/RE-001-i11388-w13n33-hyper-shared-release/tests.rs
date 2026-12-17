// SPDX-License-Identifier: MIT
include!("candidate.rs");
mod hooks {
    use std::cell::RefCell;
    thread_local! { pub static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) }; pub static BASE: RefCell<usize> = const { RefCell::new(0) }; pub static FAIL: RefCell<bool> = const { RefCell::new(false) }; }
    #[no_mangle]
    unsafe extern "C" fn release_allocation(p: *mut super::Shared, size: usize, align: usize) {
        assert_eq!((size, align), (160, 0));
        assert_eq!(p as usize, BASE.with(|b| *b.borrow()));
        EVENTS.with(|e| e.borrow_mut().push("free"));
    }
    #[no_mangle]
    unsafe extern "C-unwind" fn payload_boundary(p: *mut u8) {
        assert_eq!(p as usize, BASE.with(|b| *b.borrow()) + 56);
        EVENTS.with(|e| e.borrow_mut().push("payload"));
        if FAIL.with(|f| *f.borrow()) { panic!("offline payload unwind control"); }
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let input = std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap();
    let mut count = 0;
    for row in input.lines() {
        let fields: Vec<_> = row.split_whitespace().collect();
        let present: usize = fields[0].parse().unwrap();
        let weak: usize = fields[1].parse().unwrap();
        let fail = fields[2] == "1";
        let expected_weak: usize = fields[3].parse().unwrap();
        let expected_events = fields[4];
        let mut object = Shared { strong: 0, weak: AtomicUsize::new(weak), opaque: [0x73;32], present, payload: [0x4a;104] };
        let p = &mut object as *mut Shared;
        hooks::BASE.with(|b| *b.borrow_mut() = p as usize);
        hooks::EVENTS.with(|e| e.borrow_mut().clear());
        hooks::FAIL.with(|f| *f.borrow_mut() = fail);
        let result = std::panic::catch_unwind(|| unsafe { shared_release(&p); });
        if result.is_err() { hooks::EVENTS.with(|e| e.borrow_mut().push("resume")); }
        assert_eq!(object.weak.load(Ordering::Relaxed), expected_weak, "{row}");
        let events = hooks::EVENTS.with(|e| e.borrow().join(","));
        assert_eq!(if events.is_empty() { "-" } else { &events }, expected_events, "{row}");
        assert_eq!(object.strong, 0);
        assert_eq!(object.opaque, [0x73;32]);
        assert_eq!(object.present, present);
        assert_eq!(object.payload, [0x4a;104]);
        count += 1;
    }
    println!("independent Rust offline cases: {count}");
}
