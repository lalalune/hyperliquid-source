# RE-008 #3928 staking | Runtime disable gate for no-lockup stake

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f3c63d95c18bd8c1700ed61ca12994cbcfbd62af. Independent Rust under src/node115-staking in src/delegation.rs and tests/{live_membership,no_lockup_validator}.rs.

## Reproduce

From repository root run `bash research/work-items/RE-008-node115-staking-crate-map/no-lockup-validator/replay.sh work/check-lock` with a fresh output path. Compare after.tsv, comparison.json and the two *.hex files. offline.log records tool versions, source hashes, FDEs, static extracts and offline tests. No captured execution. To reproduce before.log on the base, add only tests/no_lockup_validator.rs and run `cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test no_lockup_validator`. before.tsv is stdout from the same driver built with the replay commands against that base. Columns are decimal status, balance, active current stake and lock class (absent, immediate, later). Rows enumerate masks 0..255 in driver.rs.

## Evidence

ELF VAs. In 0x3c37ae0..0x3c38360, 0x3c381d1 and 0x3c381da put 2 and 1 at input +0 and +8. 0x3c381ef calls via relative slot 0x64e7e70. Both success and the returning error handler advance via 0x3c37b80. The callee saves +8 at stack +0x40. For mode 2, 0x3c3517c tests bit zero. The taken branch at 0x3c35189 lands at 0x3c35492, past the profile +0xd0 flag check but before the runtime +0x288 lookup. Both store shapes send a miss to 0x3c3512b (0x95). A hit checks byte +0x18 at 0x3c355cb, rejecting nonzero with 0x10c before funds are considered. Self-undelegation writes this same flag at 0x3c3586f.

## Implementation and comparison

Previously bypassing lockup skipped both checks. The new gate always requires an enabled runtime row. The unregister test supplies the previously omitted runtime row while preserving its missing lifecycle profile. A regression test failed on the old code and now checks missing state, disabled profile, withdrawal and automatic disabling. The independent branch model checks all 256 combinations of membership, history, runtime row, both flags, bypass, pending funds and self identity. All pass including 24 formerly wrong results. All rejected actions preserve the complete input. 29 mutated instruction controls rejected. 99 Rust tests and 16 Python checks passed, including four repeated Rust tests inside Python. Assumes canonical flags and the crate's combined profile/runtime view. A disabled profile with missing runtime state cannot be represented separately here.

Two release builds agree on code and relocation records. TokenDelegate 0x2c68bb0..0x2c68e80 has 858 Rust bytes versus 720 target, with a relocation to delegate_or_undelegate_at at +0xd6. The updated 0x3c34fd0..0x3c35a0e comparison is 3,077 versus 2,622, superseding the earlier build in delegation-history for this source. Both are extent mismatches with no masks. Object relocations remain unplaced. No match or gate requested. Next trace the local aggregate and row flags before the 0x3c381ef call, including error continuation.
