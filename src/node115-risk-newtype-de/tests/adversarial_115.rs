// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct NewtypeId(u64);

#[test]
fn risk_newtype_de_binary_exits_cleanly() {
    let out = Command::new(env!("CARGO_BIN_EXE_risk_newtype_de"))
        .output()
        .expect("run risk_newtype_de");
    assert!(
        out.status.success(),
        "risk_newtype_de failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn rmp_newtype_u64_boundary_and_malformed_inputs() {
    // MessagePack positive fixint 0, 127, and uint64 max (0xcf + 8x0xff).
    assert_eq!(rmp_serde::from_slice::<NewtypeId>(&[0x00]).unwrap(), NewtypeId(0));
    assert_eq!(rmp_serde::from_slice::<NewtypeId>(&[0x7f]).unwrap(), NewtypeId(127));
    let mut max_buf = vec![0xcf];
    max_buf.extend_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(rmp_serde::from_slice::<NewtypeId>(&max_buf).unwrap(), NewtypeId(u64::MAX));

    // Negative fixint (-1 = 0xff) and truncated uint64 must be rejected.
    assert!(rmp_serde::from_slice::<NewtypeId>(&[0xff]).is_err());
    assert!(rmp_serde::from_slice::<NewtypeId>(&[0xcf, 0x01, 0x02]).is_err());
    assert!(rmp_serde::from_slice::<NewtypeId>(&[]).is_err());
}
