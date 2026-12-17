# RE-010 #3925 third address lookup in vault weight accounting

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 890ee16ce478cb0d645f00abc917adbe8b48eac7.

## Evidence

Change types: non-ui

Proof of change: Previously AmountContext::third required an externally
resolved value. Implementors can now return the store from ThirdIndex::lookup
in src/node115-vault-weight-update/amount.rs. It selects a 56-byte value
or the shared empty default, forcing initialization even on hits. Callers
supply one initially empty OnceLock across indices. Existing consumers
remain unchanged.

Runtime logs: offline.log records complete ELF VA FDEs
[0x369a210,0x369a3c2) and [0x4555250,0x455544d). See third-default for
the incoming amount call through 0x64e6498 and initial pointer. NEG
overflow at +0x88 selects a tree. Keys start at node +0x270, child
pointers at +0x350, values at +8 with stride 56. The other arm calls
the registered foundation ring search at 0x369a303, checks tag bit zero
and bounds, wraps the index and adds 24 within an 80-byte entry. Each
exit checks 0x64fb8e8. Nonzero takes the once call before selection.

Test results: The RE-004 bole_user_reply115 static harness here follows
the actual ring search instead of supplying a search result. Only memcmp
and returning once are modeled at the call boundary. Each of 732 fixtures
compares two successive calls, identifying the returned pointer by row
or static, counting once events and checking unchanged heap and selected
map header. The extra column models a supplied conversion returning 100
on token zero, using the sibling amount-stores result. Cases include
internal nodes, empty stores, wrap, unsigned ordering and shared prefixes.
Both builds agree on 1,464/1,464. Miss-only initialization loses 171
events. A 19-byte ring comparison changes 216 results.

Adding OnceLock introduced multiple symbols matching the previous
third-default replay filter. The filter now requires the Default method
suffix. Section indices changed, the full 49-byte constructor still matches.

## Reproduce

From repository root with versions and source hashes in tests.log, default
linker and unchanged lock. The probe uses rustc edition 2021 opt levels
0 and 3. Logs trim trailing spaces and omit the checkout prefix.

```sh
p=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
PYTHONPATH=tools python3 -B $p/third-lookup/replay.py
python3 -B $p/third-default/replay.py
PYTHONPATH=tools python3 -B $p/amount-sequence/replay.py
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
sha256sum -c $p/third-{default,lookup}/MANIFEST.sha256
```

Only independent Rust and static analysis ran. Valid sorted unique keys,
normal single-threaded initialization. No poisoned state, unwind, allocator,
tree shape or compiled lookup identity claim. No masks or additional
registration or gate requested. Next trace the extra conversion at
0x3694920 after zero-key membership.
