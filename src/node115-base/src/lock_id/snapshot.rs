//! Independent copy of the held-lock records behind a thread-local key.

use super::held::HeldRow;
use std::{cell::RefCell, thread::LocalKey};

pub fn snapshot(storage: &'static LocalKey<RefCell<Vec<HeldRow>>>) -> Vec<HeldRow> {
    storage.with(|rows| rows.borrow().clone())
}
