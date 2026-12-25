# RE-008 #3928 · Jailed membership at the retirement boundary

Staking, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. MIT Rust in
src/node115-staking/src/snapshot/{history,membership}.rs and tests/jailed_history.rs.
Same crate lockfile. The parent comparison covers a standalone record helper.
The live library previously had only the stake capture and release half
(before.log shows the new test on base).

## Reproduce

From the root with rustc 1.95.0 (59807616e), Python 3 and Capstone 5.0.7.
Only the independently built Rust runs. Use make fde-index if the TSV is absent.

```sh
p=research/work-items/RE-008-staking-jailed-history-420bba0/live-tick
python3 "$p/check.py" | diff - "$p/static.log"
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test jailed_history --test history_membership --test live_membership --test self_exit
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --release --test jailed_history
```

## Evidence

static.log records ELF VAs (.text file offset VA minus 0x1000), four
complete FDE input hashes and selected instructions. Caller 0x3c3fb29
passes +0x150 and the incoming round before the conditional stake capture
0x3c3fc80, lagged lookup 0x3c3fc90 and removal 0x3c40180 from +0x180.
The clone source +0x30 relative to the first receiver aliases that set.
The saturating last-key sum at 0x420bcdb uses +0x28 and skips the whole
write below the deadline. +0x48 bounds retention after upsert. The
insert helper tests the 64-row boundary on a miss and the pop helper
checks length below 32. See the parent packet for the tree and clone paths.
The replay rejects four independent one-bit changes to the call, strict
branch and both size thresholds after authenticating the original.

## Implementation and limits

StakingHistories::tick preserves the pre-release set with an owned clone
and independent policy, then runs the existing stake tick. The ring/tree
model assumes sorted unique rounds. tests.log shows 18 debug passes and
two release passes including saturation, equal-key replacement, zero
capacity, early skip, promotion and compaction. No execution of #115,
new byte registration, masks or gate claim. Physical tree layout, allocator,
unwind, serialization and the meaning of +0x170 remain open. Next trace
the consumer of retained jail rows independently of stake lookup.

Repository check: make catalogue-check failed in tools/byte_progress.py:189
on the unchanged research/byte-windows.json inputs (catalogue.log). No shared
registry, comparison inputs or catalogue edits in this change.

Initial make verify flagged the live history.rs hash in
RE-008-i3928-register-validator-emulation-115. Replayed
`cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test register_validator_emulation_115`
against the unchanged 39 registration and 24 retirement vectors (retire.log),
then refreshed that single source hash and verified all ten entries.
