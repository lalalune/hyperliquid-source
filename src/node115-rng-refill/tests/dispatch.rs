#[path = "../src/dispatch.rs"]
mod dispatch;
use core::cell::Cell;
use dispatch::*;

#[test]
fn detector_return_and_published_word_have_distinct_roles() {
    let cache = Cell::new(0);
    let mut calls = 0;
    let path = select_path(
        || cache.get(),
        || {
            calls += 1;
            cache.set(0xc000);
            0x200
        },
    );
    assert_eq!((path, calls), (RefillPath::Bit14, 1));
}

#[test]
fn high_word_suppresses_detection_without_selecting_an_arm() {
    let mut loads = 0;
    let path = select_path(
        || {
            loads += 1;
            1 << 63
        },
        || panic!("nonempty cache"),
    );
    assert_eq!((path, loads), (RefillPath::Fallback, 4));
}
