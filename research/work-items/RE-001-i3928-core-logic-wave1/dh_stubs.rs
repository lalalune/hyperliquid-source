#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::sync::LazyLock;

#[repr(C)]
pub struct UserState {
    pub data: [u64; 4],
}

pub static EMPTY_USER_STATE: LazyLock<UserState> = LazyLock::new(|| UserState { data: [0; 4] });
