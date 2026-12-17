//! Ownership transfer on the custom error arm of #115 position repair.
use super::{Custom, Diagnostic};

#[repr(C)]
pub struct Payload {
    tag: usize,
    text: Box<str>,
}

#[inline(never)]
pub fn located(payload: Payload, line: usize, column: usize) -> Box<Custom> {
    Box::new(Custom {
        tag: payload.tag,
        text: payload.text,
        line,
        column,
    })
}

/// Only an unlocated error gives up its allocation. The text itself moves.
#[inline(never)]
pub fn repair(record: Box<Custom>, position: &Diagnostic) -> Box<Custom> {
    if record.line != 0 {
        return record;
    }
    let Custom { tag, text, .. } = *record;
    located(Payload { tag, text }, position.line, position.column)
}
