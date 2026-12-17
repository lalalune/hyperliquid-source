# RE-008 #3928 · Live profile changes and epoch eligibility

Staking, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7f70f5e171be689b33346312194e6afdf160cdd0` and the accompanying
changes to `src/node115-staking/{src/validator_lifecycle.rs,tests/live_membership.rs}`.
Does disabling delegations prevent an owner crossing the self-stake minimum,
or also remove an owner who already meets it?

## Static observations

ELF VAs, .text file offset = VA − 0x1000. See [offline.log](offline.log)
for selected instructions, FDE ranges, slots and versions.

* Change input +0x63 at 0x3c3d543 goes to stack +0x36. At 0x3c3e7b5
  only 2 inherits the stored profile byte +0x50. 0x3c3e852 puts the byte
  at stack +0x3d0, offset +0x50 from the candidate passed to 0x3c3a700.
  0x469b656 and 0x3c3ad5d return that word at result +0x58. Failure
  branches away at 0x3c3e893. Success moves stack +0xa8 to +0x370,
  offset +0x50 of the replacement passed at 0x3c3e9bc to 0x3cdd700.
  The map is state +0xd0 saved at 0x3c3d750. A flag-only patch skips
  the time row. Even the clock writes at 0x3c3ec32 cover +12..+23.
* On a ring hit 0x3cdd89b leads to 0x3cddbf2. The store at 0x3cddaef
  and the normal delegation check at 0x3c35487 use the same 112-byte
  stride, +24 payload and +80 flag. A one branches to 0x3c355d2 and
  status 0x10c. The independent runtime byte at state +0x288 row +24
  can still refuse delegation. This extends the [registration evidence](../../RE-010-node115-registration-profile-flag/README.md)
  to a later edit of an occupied profile.
* The [epoch filter](../eligibility-prefix/README.md) uses the profile
  lookup result at 0x3d5d70a. For an unprotected owner and positive
  minimum, 0x3d5d8bb compares live self stake with state +0x308.
  The unsigned below edge skips the owner. Equality passes.

## Evidence

Change types: non-ui

Proof of change: The Rust model duplicates one profile flag across two views.
`submit_profile_change_live` mirrors the validated result into the existing
delegation view only after success. With a fixed historical active row and
minimum 100, the base erroneously allowed an extra unit at 99. The live
path blocks it until re-enabled. Disabling again at 100 preserves selection.
An empty name leaves delegation state unchanged. Clearing the profile flag
preserves a runtime refusal.

Test results: Run `bash research/work-items/RE-008-node115-staking-crate-map/live-profile-eligibility/replay.sh`
from the repository root. 109 locked offline staking tests passed on
cargo/rustc 1.97.1. Five in-memory controls distinguish a changed writer
stride, payload or field offset, inverted refusal and exclusion at equality.

Runtime logs: [before.log](before.log) records the base failure and
[offline.log](offline.log) the static checks and Rust test summaries.
To reproduce the failure, use a disposable copy of the base under
`work/w4/base` with the new test file. In both calls replace
`submit_profile_change_live` with `submit_profile_change`, drop the first
argument and pass `Some(&h)` last. Prefix the unused closure argument
with an underscore. The adapted test SHA-256 is
`aa0ffd79083d1487c8dc9e6ae6b1293953863154415f42a1c199ab4480180aad`.

    cargo +stable test --offline --locked --manifest-path work/w4/base/src/node115-staking/Cargo.toml --target-dir work/w4/base-build --test live_membership profile_changes_gate

## Limits

Assumes canonical flags and paired live rows. A missing runtime row cannot
represent an independent profile in the combined delegation view. Detached
calls still affect only lifecycle state. No captured execution, compiled
comparison, masks or gate claim. The outer action caller and epoch scheduling
remain to be integrated once their state ownership is established.

## Existing packet check on this host

[packet-check.log](packet-check.log) retains the result with the checkout
prefix removed. Five of six Python checks passed. The parent packet's
exact records comparison fails independently of the Rust changes. Diffing
`build_records(ElfImage(TARGET_BIN))` against the unchanged records.json
found only Capstone 4.0.2 versus 5.0.7 and the rendering of the same
64-bit immediate at 0x469b604 as -0x3e9 versus 0xfffffffffffffc17.
All ten facts and six controls pass on fresh records. No records rewritten.

    python3 -B -m unittest -v tests.test_node115_staking_crate_map.TestNode115StakingCrateMap.test_{live_binary_verification_and_negative_controls,manifest_covers_all_packet_files,rust_lifecycle_constants_match_records,no_pycache_in_packet_dir} tests.test_staking_closure_115
