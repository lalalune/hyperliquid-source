//! Cooperative admission at the restart join poll (0x2e4adb0).
use std::{
    cell::Cell,
    task::{Context, Poll, Waker},
};

struct Restore<'a> {
    budget: &'a Cell<Option<u8>>,
    saved: Option<u8>,
}
impl Drop for Restore<'_> {
    fn drop(&mut self) {
        if self.saved.is_some() {
            self.budget.set(self.saved);
        }
    }
}

/// One poll with an explicit task-local budget. None represents an
/// unconstrained poll. The caller supplies runtime deferral and the
/// task's reader, which may itself use the same budget.
pub fn poll_join<R, E>(
    budget: &Cell<Option<u8>>,
    cx: &mut Context<'_>,
    defer: impl FnOnce(&Waker),
    read: impl FnOnce(&Waker) -> Poll<Result<Option<R>, E>>,
) -> Poll<Result<Option<R>, E>> {
    let saved = budget.get();
    if let Some(left) = saved {
        if left == 0 {
            defer(cx.waker());
            return Poll::Pending;
        }
        budget.set(Some(left - 1));
    }
    let mut guard = Restore { budget, saved };
    let result = read(cx.waker());
    if result.is_ready() {
        guard.saved = None;
    }
    result
}
