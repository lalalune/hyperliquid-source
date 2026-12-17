# RE-009 storage #3910 · Who releases the directory on EVM open failure?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5c03735e278e53d954361ab5686127631f058399`. The original budget
model stopped at a result niche. The new independent
`src/node115-owned-db-open/unwind.rs` emits remaining outer-frame releases
for nine exceptional call sites. No new dependencies or binary execution.

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) records ELF VA instructions,
resolved calls and the 15 LSDA rows. FDE 0x12aa484 covers
[0x4524660,0x4524adb), called at 0x37bf00c (parent replay). The CIE's
pcrel sdata4 fields lead to LSDA 0x33deb0. Its call-site table is ULEB128.
The directory moves to output +80 at 0x45248c9. Both 0x4524976 and
0x45248dd land at 0x4524a88. The former has R13B=1 from a null options
result, the latter has zero. Copying that flag into BPL controls the
directory decrement after dropping block options. Likewise the null cache
path preserves BPL=1 where the post-publication cache release has zero.
The 0x45249b4 unwrap pad conditionally frees the error buffer before
destroying options. Capacity is inferred from the free arguments.
Names follow the sibling RE-009-node115-owned-native-open bindings.

Test results: From repository root run the commands below. The budget
record replay matched, 14 Python and 10 Rust tests passed. Rustc 1.95.0
at opt levels 0 and 3 agreed on 11/11 traces each including zero, one
and all-bits-set capacity (synthetic branch input). Three mutations
invalidate a landing address or alter a cleanup decision.

Runtime logs: [offline.log](offline.log) captures static target analysis
and execution solely of the synthetic Rust probe.

```sh
p=research/work-items/RE-009-node115-owned-db-open-budget/evm-unwind
python3 tools/owned_db_open_budget_115.py | diff - "$p/../records.json"
python3 -m unittest tests.test_owned_db_open_budget_115
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
python3 "$p/replay.py" | diff - "$p/offline.log"
```

## Limits

This compares ordered actions, with no byte masks or registration request.
The CFG walk uses the continuing non-final reference edges. Last-reference
helpers, nested cleanup failures and the old-cache replacement site
0x45247e3 are excluded. A pad does not prove runtime reachability or
allocator unwind. No storage gate requested. Next resolve the nested
options record's release order and cache aliases on final decrements.
