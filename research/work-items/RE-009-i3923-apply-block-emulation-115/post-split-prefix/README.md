# RE-009 #3923 · Which descriptor does apply_block drop after a history split?

Component abci, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Independent MIT Rust in
`src/node115-abci/src/apply_block_115.rs` and integration coverage in
`src/node115-abci/tests/apply_block_emulation_115.rs`. No dependency changes.

## Evidence

Change types: non-ui

Proof of change: At base both split hooks borrowed the input immutably.
The caller could only dispatch cleanup on the original tag. The 76 historical
vectors stub the split functions and leave this tag alone. They cannot
distinguish an original tree from a discarded prefix converted to a deque.

Observed ELF VAs and bytes are in target.log, including readelf FDE extents
and complete body digests. The script decodes the six ranges linearly and
prints focused excerpts. Raw and digest calls at 0x5a0584e and 0x5a05ee3 pass
engine+0x3e0 and +0x400 in RSI. Both reload [rbx] after the call and compare
with 1<<63. A different nonzero word reaches 0x5a05af6 or 0x5a05f44,
multiplies capacity by 40 and calls via slot 0x64df4a0. Zero skips release.

In 0x4de4a60 and 0x4de5ad0 the left count in RAX and right count in R13
are independently compared with 31 using unsigned JA. On the small left
path, collectors 0x5b9b710 and 0x5b74f20 size storage at 40 bytes per row.
Stores at 0x4de4d76 and 0x4de5d86 replace the input descriptor with a
zero-head ring before the right count check. See also the existing
RE-009-node115-abci-history-split-off packet for key ordering and demotion.
The ring paths partition by unsigned key below cutoff and allocate the
suffix separately. Ring entries in the Rust API are already in logical order.

Inference and implementation: expose the mutable prefix through both hook
signatures. Hook implementations can call `split_to_deques` for ring inputs
and tree splits where both parts demote. It returns None without mutation
if native tree shape is still needed. The existing fixture hook keeps its
historical stub behavior for the 76 recorded rows. A separate invocation
using b01_empty_block_normal with two synthetic 50-row trees uses real
splits. Watermarks 30 and 18 yield prefix lengths 31 and 19, hence releases
of 1240 and 760 bytes and suffixes 31..50 and 19..50. No captured execution.

Test results: checks.log records source hashes, rustc 1.95.0, debug suite,
release integration test, base verification and unrelated catalogue failure.
The registry has overlapping data entries including node115-sysroot-data-63f3c50
and node115-vaults-relro-63f3c50. No registry edits.

Runtime logs: controls.log records an isolated simulation of the old read-only
boundary (split a clone, losing both prefix updates), a 32-row threshold
mutation, and corrected replay. Both mutations fail distinct tests. Additional
controls cover either side retaining 32 rows and a wrapped ring with MAX key.

## Reproduce

From repository root on Linux with the versions in target.log and checks.log,
run the following offline. The controls leave isolated builds under work/.

```sh
p=research/work-items/RE-009-i3923-apply-block-emulation-115/post-split-prefix
python3 "$p/inspect_prefix.py" | diff -u "$p/target.log" -
bash "$p/controls.sh"
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo test --offline --locked --release --manifest-path src/node115-abci/Cargo.toml --test apply_block_emulation_115
make verify
make catalogue-check
```

## Limits

Static semantic comparison only. No compiled window, masks, new registration
or gate requested. The synthetic case is derived from target branches, not a
captured checkpoint replay. Allocation failure, unwind, native tree shapes,
helper identity, relocations and full block behavior remain open. Next recover
the surviving tree height for splits with at least 32 retained rows.
