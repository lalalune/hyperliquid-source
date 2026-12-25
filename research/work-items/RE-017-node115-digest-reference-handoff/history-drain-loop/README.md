# RE-009 #3923 ABCI history drain after consuming a prefix

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 7a75467e196dc77955ea453b1a6cecc65065e2ae. Static ELF VAs.

## Reproduce

From repository root with work/ present, Python 3.12.3 with assertions,
Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0. No Cargo.
Only the local probe using System runs.

    set -eo pipefail
    q=research/work-items/RE-017-node115-digest-reference-handoff/history-drain-loop
    rustfmt --edition 2021 --check "$q/loop.rs"
    python3 -B "$q/check.py" | diff -u "$q/results.log" -

## Evidence

Change types: non-ui

Runtime logs: results.log contains the assembled Rust source and
stdout hashes, compile options, per-cut ordered hashes, FDE bounds
(start and size), complete body hashes and visited instruction bytes.
The probe joins tree-sequence's recorder with 8192 slots, the Row,
Nested and Map types from history-iterators, Bucket and History from
history-cursor and loop.rs. It excludes the compile-only allocator.

Proof of change: history-cursor supplied a single outer return.
Here both +0x19 and +0xb0 in each of 0x5252bc0, 0x52546f0,
0x51c0b00 and 0x51c0e20 use 0x51e32b0 with output at rsp+8.
Its leaf count is at +0x37a. The parent pointer is at zero and
the child index at +0x378. Internal descent starts at +0x380.
The word at rsp+24 is an index into values starting at +96 with
72-byte stride. The caller passes each tree descriptor into the
tree-sequence model of 0x52505f0 and 0x51dbd10. Unwritten words
receive distinct nonzero placeholders. At 0x51dbdd3 a zero tag
bypasses their use for descent. Null outer returns exit at +0x105.

For twelve ascending rows with six consumed, the first release is
896 bytes for the exhausted left leaf, before the 288-byte flat
buffer of separator six. The nested twelve-entry tree later drops
1072-byte leaves and a 1168-byte internal node. Outer releases
finish with the right leaf and 992-byte parent. See the full list
after the 12 6 row in results.log.

## Implementation and comparison

Test results: two independent rustc builds yield identical size
streams. Each of four static paths agrees on 81 cuts, 7195 outer
returns including prefixes, 4490 remaining row drops and 28425
ordered release sizes during drain. 25 single-bit mutations fail.
There are no byte masks or new compiled identity claims.

## Results and limitations

The ascending split model uses tree-sequence's shape with separate
typed memory per nested invocation. Prefix consumption reuses the
outer advance, discards prefix events and restarts the caller
setup with the resulting iterator. No builder stop reachability
claim. Flat queues have no live elements, so 0x585c6e0 is modeled
by argument and call clobbers only. Sizes come from local Rust.
Pointer and flag checks are static. Prologues and epilogues are
abstracted. No guard unwinding, allocator identity, original types
or whole ELF proof. Existing foundation coverage includes
node115-w20-sysroot-mono-51e32b0. No registration or gate requested.
Next trace populated wrapped queues through the same mixed drain.
