#[path = "../../../src/node115-base/src/lock_id/held.rs"]
pub mod held;

use std::{cell::RefCell, thread::LocalKey};

/// Taking the key's address emits the callback used by the indirect entry.
#[inline(never)]
pub fn storage() -> &'static LocalKey<RefCell<Vec<held::HeldRow>>> {
    &held::HELD
}
