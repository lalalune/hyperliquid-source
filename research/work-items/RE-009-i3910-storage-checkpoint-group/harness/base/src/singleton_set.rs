use parking_lot::{Mutex, MutexGuard};
use std::collections::BTreeSet;
pub struct Singleton {
    group: &'static str,
    name: String,
    renamed: bool,
}
impl Singleton {
    /// 0x1560e30, production token.rs
    pub fn new(group: &'static str, name: &str) -> Self {
        if !names().insert(key(group, name)) {
            panic!("Singleton already created: {name}");
        }
        Self { group, name: name.to_owned(), renamed: false }
    }
}

static NAMES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

#[inline(always)]
fn names() -> MutexGuard<'static, BTreeSet<String>> {
    NAMES.lock()
}

#[inline(always)]
fn key(group: &str, name: &str) -> String {
    format!("{group}::{name}")
}

impl Singleton {
    pub fn renamed(&self) -> bool {
        self.renamed
    }
}






/// 0x1570bf0
impl Drop for Singleton {
    fn drop(&mut self) {
        let key = key(self.group, &self.name);
        if !names().remove(&key) {
            panic!("Singleton never created: {key}");
        }
    }
}
