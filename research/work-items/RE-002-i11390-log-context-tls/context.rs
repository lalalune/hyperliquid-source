// SPDX-License-Identifier: MIT
use std::cell::RefCell;
use std::collections::HashMap;
thread_local! {
    static CONTEXT: RefCell<HashMap<String, String>> = RefCell::new(HashMap::new());
}
#[no_mangle]
pub fn value_len(key: &str) -> usize {
    CONTEXT.with(|m| m.borrow().get(key).map_or(0, |v| v.len()))
}
