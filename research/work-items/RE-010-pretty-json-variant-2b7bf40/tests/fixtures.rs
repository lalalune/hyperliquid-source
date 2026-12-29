// Observe the real Vec and writer. Never borrow the buffer across a write.
use std::cell::{Cell, RefCell};

#[derive(Debug, PartialEq)]
pub enum Call {
    Grow { len: usize, extra: usize, from: usize, to: usize },
    Append(Vec<u8>),
    Escape { prefix: Vec<u8>, key: Vec<u8> },
}

thread_local! {
    static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) };
    static FAIL: Cell<bool> = const { Cell::new(false) };
}

pub fn take() -> Vec<Call> {
    CALLS.take()
}

pub fn fail_next_escape() {
    FAIL.set(true);
}

pub fn on_append(buf: &Vec<u8>, old_cap: usize, bytes: &[u8]) {
    let len = buf.len();
    let extra = bytes.len();
    let to = buf.capacity();
    assert_eq!(to > old_cap, extra > old_cap - len);
    assert!(to - len >= extra);
    CALLS.with_borrow_mut(|calls| {
        if to > old_cap {
            calls.push(Call::Grow { len, extra, from: old_cap, to });
        }
        calls.push(Call::Append(bytes.to_vec()));
    });
}

pub fn on_escape(buf: &[u8], key: &[u8]) {
    CALLS.with_borrow_mut(|calls| {
        calls.push(Call::Escape { prefix: buf.to_vec(), key: key.to_vec() });
    });
    if FAIL.replace(false) {
        panic!("injected writer failure");
    }
}
