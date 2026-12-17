// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn spot_value_binary_exits_cleanly() {
    let out = Command::new(env!("CARGO_BIN_EXE_spot_value"))
        .output()
        .expect("run spot_value");
    assert!(
        out.status.success(),
        "spot_value failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn ext_token_value_checked_mul_and_overflow_rejection() {
    let meta = ext::Meta { a: 0, ptr: std::ptr::null(), len: 0 };
    assert_eq!(ext::token_value(12, 1, &ext::Px(50), false, &meta), Some(600));
    assert_eq!(ext::token_value(0, 1, &ext::Px(u64::MAX), true, &meta), Some(0));
    assert_eq!(ext::token_value(u64::MAX, 1, &ext::Px(2), false, &meta), None);
    let ctx = 7u64;
    assert!(ext::token_px(std::ptr::null(), 0, &ctx).is_none());
    ext::report(false);
    ext::report(true);
}
