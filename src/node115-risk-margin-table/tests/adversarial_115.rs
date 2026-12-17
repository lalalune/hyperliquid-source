// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn recon_binary_runs_margin_table_partition_point_paths_deterministically() {
    let bin = env!("CARGO_BIN_EXE_recon");
    let first = Command::new(bin).output().expect("execute recon binary");
    assert!(
        first.status.success(),
        "recon failed: stderr={}",
        String::from_utf8_lossy(&first.stderr)
    );
    let out1 = String::from_utf8(first.stdout).expect("utf8 stdout");
    let lines: Vec<&str> = out1.lines().collect();
    assert_eq!(lines.len(), 2, "expected compare + range count lines: {out1:?}");
    assert_eq!(lines[0], "1 0", "expected MarginTable compare(&a,&b)=1 and compare(&b,&a)=0");
    assert_eq!(lines[1], "3", "expected keys 100, 200, 300 strictly above Excluded(3)");

    let second = Command::new(bin).output().expect("re-execute recon binary");
    assert!(second.status.success());
    assert_eq!(out1, String::from_utf8(second.stdout).expect("utf8 stdout"));
}
