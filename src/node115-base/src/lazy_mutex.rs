//! Identity and reentry handling shared by the two lazy mutex callers at
//! 0x14c2a40 and 0x14c2b50. The protected payload supplies its own locking.

use crate::lock_id::{LockId, LockOrderingViolation};
use std::sync::OnceLock;

pub struct LazyLockId {
    name: &'static str,
    id: OnceLock<LockId>,
}

impl LazyLockId {
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            id: OnceLock::new(),
        }
    }

    pub fn id(&self) -> &LockId {
        let name = self.name;
        self.id.get_or_init(move || {
            let mut id = LockId::new(name.to_owned());
            id.deadlock_detection = true;
            id
        })
    }

    /// Return true on reentry, dropping the supplied closure without calling it.
    pub fn run(&self, payload: impl FnOnce(&[LockOrderingViolation])) -> bool {
        let id = self.id();
        if id.is_held() {
            eprintln!("lazy mutex: {}", self.name);
            return true;
        }
        id.with_tracking(|_, violations| payload(violations));
        false
    }
}
