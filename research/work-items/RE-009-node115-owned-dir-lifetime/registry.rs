#![forbid(unsafe_code)]

use parking_lot::{Mutex, MutexGuard};
use std::collections::BTreeMap;

#[path = "../../../src/node115-db/src/owned_db_home/singleton.rs"]
pub mod singleton;

fn registry() -> MutexGuard<'static, BTreeMap<String, ()>> {
    static NAMES: Mutex<BTreeMap<String, ()>> = Mutex::new(BTreeMap::new());
    NAMES.lock()
}

#[path = "../../../src/node115-db/src/owned_db_home/build_mode.rs"]
pub mod build_mode;

// Check insertion, duplicate and removal results with the same concrete key type.
#[inline(never)]
pub fn check_membership() {
    use std::hint::black_box;
    let names = Mutex::new(BTreeMap::<String, ()>::new());
    let insert = black_box(BTreeMap::<String, ()>::insert);
    let remove = black_box(BTreeMap::<String, ()>::remove::<String>);
    let path = black_box(String::from("OwnedDbDir::fixture"));
    assert_eq!(insert(&mut names.lock(), path.clone(), ()), None);
    assert_eq!(insert(&mut names.lock(), path.clone(), ()), Some(()));
    assert_eq!(remove(&mut names.lock(), &path), Some(()));
    assert_eq!(remove(&mut names.lock(), &path), None);
}
