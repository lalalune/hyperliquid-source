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
