# RE-002 · Testing the official Rust SDK lockfile against node #115

The published Hyperliquid Rust SDK 0.6.0 contains a source lock with 422 package entries and 399 distinct package names. 71 names also occur among the 124 distinct vendor package names recovered from node #115. Five of the 18 explicitly versioned node directories have a matching version in the lock. For example, the lock has socket2 0.5.9, while the node has explicit paths for socket2 0.4.10 and 0.5.7. It has base64 0.13.1 and 0.21.7, while the node contains a base64 0.20.0 directory. None of the eight node fork directory names occurs as a package name in this SDK lock.

The target is Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Every vendor and fork directory used by the comparison is checked as a literal in that ELF. The shared names are public source leads. The conflicting versions rule out substituting this lockfile for the node's production lockfile. [Target vendor inventory](../RE-002-node115-vendor-inventory/README.md)

## Which crate came from the official repository

A two-page crates.io query for `hyperliquid` on December 11, 2026 returned 112 results. Four package records named the official Rust SDK repository. Their crate archive checksums and VCS records distinguish them. Against official branch tip `fafdbc2e3e5cc0bf1bda31dc49e2b0317bf6233c`, the GitHub comparison returned the following results.

| Package archive | Published VCS commit | Relationship to official tip |
| --- | --- | --- |
| hyperliquid_rust_sdk 0.6.0 | 67ee7fcb114e69f746b1efe737414e50bf261ab7 | Ancestor, with 24 commits from this release to the tip. The archive's original manifest equals the file at the recorded commit. |
| hyperliquid_rust 0.2.1 | 9fcfdfa432cfd2cbead26bd567018548f5f6dd9d | Yanked release, sharing a registry owner with the SDK. The branch histories diverge. |
| hyperliquid_rust_sdk-abrkn 0.10.0 | c9e508cef65be97f4f2eb27a1fd2a1a9270eeec3 | Separate registry owner. The branch histories diverge. |
| hl_sdk_yz 0.6.1 | 1e96a17d19007efc0fe083fb053acd313f1d7140 | Dirty source recorded in archive, separate registry owner. GitHub returned 404 for comparison with the official tip. |

The SDK release uses ethers. The official branch tip uses Alloy. Neither the current repository declaration nor a crate's repository URL determines the node's dependency graph. [Published SDK](https://crates.io/crates/hyperliquid_rust_sdk/0.6.0) · [Official release manifest](https://github.com/hyperliquid-dex/hyperliquid-rust-sdk/blob/67ee7fcb114e69f746b1efe737414e50bf261ab7/Cargo.toml) · [Official branch manifest at the audited tip](https://github.com/hyperliquid-dex/hyperliquid-rust-sdk/blob/fafdbc2e3e5cc0bf1bda31dc49e2b0317bf6233c/Cargo.toml)

## Offline reproduction

Download the [published archive](https://static.crates.io/crates/hyperliquid_rust_sdk/hyperliquid_rust_sdk-0.6.0.crate) to ignored storage or use a local cache. SHA-256 is `6e98c1caa302f8365034565d962f142940303c66a63b4ff3db1126314ddfa678`. From the repository root, Python 3.11+ reproduces the full [comparison](comparison.json).

```sh
packet=research/work-items/RE-002-node115-public-sdk-lock
python3 -B "$packet/compare.py" work/dep-pr-review/crates/hyperliquid_rust_sdk-0.6.0.crate | cmp "$packet/comparison.json" -
```

The comparison checks registry and target hashes, release commit metadata, all 131 vendor directories, and both matching and missing version controls. Names without embedded versions remain ambiguous. This is build-provenance evidence and changes no reconstruction gate.
