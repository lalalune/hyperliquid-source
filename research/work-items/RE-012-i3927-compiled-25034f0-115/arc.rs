// SPDX-License-Identifier: MIT
// Appended to wave 19 in place of the unrelated sibling callers.
type Value = std::sync::Arc<foundation::shared::Shared>;

impl profiled::Step for Value {
    #[inline]
    fn step(lock: ProfiledRwLock<Self>) -> ProfiledRwLock<Self> {
        lock
    }
}

#[unsafe(no_mangle)]
pub fn construct(value: Value, name: &str) -> ProfiledRwLock<Value> {
    ProfiledRwLock::new(value, name)
}

fn main() {}
