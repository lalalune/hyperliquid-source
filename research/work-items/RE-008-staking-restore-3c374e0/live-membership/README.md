# RE-008 #3928 · Restoring jailed membership from live profiles

Staking on Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 02ecf5c19648c2899a7152e99b9832ea40197a85. MIT implementation in
src/node115-staking/src/snapshot/membership.rs and tests/restore_membership.rs.
The parent standalone comparison did not expose this operation on
ValidatorLifecycleState (before.log shows the new test on base).

## Reproduce

Root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e), existing
crate lockfile. Use make fde-index if needed. Only local Rust ran.

```sh
p=research/work-items/RE-008-staking-restore-3c374e0/live-membership
python3 "$p/check.py" | diff - "$p/static.log"
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test restore_membership --test jailed_history --test live_membership --test register_validator_emulation_115
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test restore_membership --release
```

## Evidence and scope

static.log hashes four complete FDEs, prints selected bytes and control flow
(ELF VA minus 4096 for file offset) and rejects four one-bit mutations.
0x3c375d0 builds from +0xd0 via 0x451d9ea. The 16+4 bytes at profile
+60 and +76 identify the signer, independent of owner, stake or flags.
0x3c3765f collects from +0x180 with the active set and +0x1e8. Active
equality 0x3d6f0e9 and retired hits 0x3d6f158/16d all resume iteration.
On success 0x3c376b8 removes each collected key. See parent comparison
for layout, first-element path, cache and unwind evidence.

The Rust projection assumes consistent retired_signers keys including
legacy undated inputs. It implements final membership after successful
initialization, excluding cache, panic paths and native representation.
tests.log records 10 debug and 2 release passes including all eight
membership combinations, repeat restore and 100 distinct suffixes.
An initial fixture expected dates from absent history. Explicit zero
dates now distinguish dated records from the undated mask cases.
Repository checks on base failed outside this edit (repository.log,
make verify and make catalogue-check). No new masks, build identity,
window or gate requested. Next verify the fork caller's two captures.
