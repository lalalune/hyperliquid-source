//! Layout model of the 64-byte missing-field initializer at node #115 0x3b82e70.
//! The payload types remain open. Only the empty state is observed here.
use std::collections::VecDeque;

pub struct Window {
    pub entries: VecDeque<u64>,
    pub last: Option<u64>,
    pub period_millis: u64,
    pub periods: usize,
}

#[no_mangle]
pub fn daily() -> Window {
    Window {
        entries: VecDeque::new(),
        last: None,
        period_millis: 24 * 60 * 60 * 1000,
        periods: 365,
    }
}

#[test]
fn fallback_layout() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Window>(), 64);
    assert_eq!(offset_of!(Window, last), 0);
    assert_eq!(offset_of!(Window, entries), 16);
    assert_eq!(offset_of!(Window, period_millis), 48);
    assert_eq!(offset_of!(Window, periods), 56);
    let w = daily();
    assert_eq!(w.last, None);
    assert_eq!(w.entries.capacity(), 0);
    assert!(w.entries.is_empty());
    assert_eq!(w.period_millis, 0x5265c00);
    assert_eq!(w.periods, 0x16d);
}
