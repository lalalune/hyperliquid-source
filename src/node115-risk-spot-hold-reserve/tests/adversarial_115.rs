// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn spot_hold_reserve_recon_binary_exits_cleanly_and_deterministically() {
    let bin = env!("CARGO_BIN_EXE_recon");
    let first = Command::new(bin).output().expect("run spot-hold-reserve recon");
    assert!(
        first.status.success(),
        "recon failed: stderr={}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(first.stderr.is_empty());
    let second = Command::new(bin).output().expect("re-run spot-hold-reserve recon");
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);
}
