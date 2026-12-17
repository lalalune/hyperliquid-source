# RE-009 · #11359 · Six compact Exchange guards

Linux x86-64 hl-node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Storage and ABCI. Tested base `45fabc7fee3d4300f93cd1b48e8c032e152f4d36`.
The root report, tests and compact reader on main
`fb902e17b6a05d0b0f6a9669987d044804705360` matched that base.
The [earlier report](../RE-009-i11359-hl-node-root-inputs/README.md)
covered 13 fields. The missing step was to pass the standalone BucketGuard
fields from a materialized compact state through the recovered child layout.

## Native evidence

The [existing writer and visitor check](../RE-009-node115-rmp-exchange-bucket-guards/verify.py)
authenticates the full target and binds all six 16-byte fields to the
descriptor at 0x64a8200. Its method at +0x18 resolves to 0x46f4560.
Coordinates are ELF virtual addresses. The [writer join](../RE-009-node115-checkpoint-to-root-slots/README.md)
independently checks 606 instruction pins, including the compact and expanded
layouts. Only the compact offsets below are used.

| Slot | Field | Compact offset | Writer load |
| --- | --- | --- | --- |
| 4 | funding_distribute_guard | 0x4158 | 0x5480e6d |
| 5 | funding_update_guard | 0x4168 | 0x5480e8c |
| 14 | cancel_aggressive_orders_at_open_interest_cap_guard | 0x4178 | 0x5480fdc |
| 20 | book_empty_user_states_pruning_guard | 0x4188 | 0x54810c1 |
| 33 | begin_block_logic_guard | 0x4198 | 0x54812b2 |
| 43 | hip3_stale_mark_px_guard | 0x41d8 | 0x5481416 |

The writer at 0x5617020 names the +8 word `last_bucket` and the +0 word
`bucket_millis`. The raw visitor expects two children at 0x46f4586,
takes +8 at 0x46f4590 and calls through 0x64df530 to 0x14199b0.
It advances one 24-byte child record and dispatches the base word through
0x64df5d0 to 0x141b3c0. Each appender writes a full eight-byte word.
The native child order is therefore the reverse of the physical word order.

## Rust integration and controls

[The new visitor](../../../src/hl-node/src/checkpoint_root/bucket_guards.rs)
hashes each little-endian word independently and returns children 0 and 1,
in that order, below the original slot index. The parent checks the compact
extent, height and supported tags before calling the visitor. It rejects
duplicate visitor indices. A zero word is still present. This does not
establish which values are valid inputs to a live timer or replay transition.

The compact report now exposes **19 of 59** positions and names the 40
unavailable ones. The local engine still supplies zero native captures.
Neither source yields a partial root digest. Guards nested inside auctions
are outside this visitor.

[Tests](../../../src/hl-node/tests/checkpoint_root.rs) reuse independent
[BLAKE3 word vectors](../RE-009-node115-compact-exchange-root-fragment/reference.tsv)
for both children of all six guards, including the zero word, high-bit values
and asymmetric byte patterns. A separate control flips each of the 768 input
bits and requires exactly one change at the expected child position. The
48-byte gap before the final guard is poisoned as a separate offset check.
The 13 original rows are compared directly against the prior compact decoder.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3, Rust
1.95.0 and the repository's locked offline crate inputs.

```sh
p=research/work-items/RE-009-i11359-compact-bucket-guards
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

The [replay](replay.py) verifies pinned inputs and reruns the existing ELF
checks. The [before](before/) files are byte-for-byte copies of the earlier
report and test. Only the paths of the two original source hashes in its
manifest changed. A disposable copy of the current hl-node crate runs the
original 13-slot test under `work/` with those two files substituted.
It uses the same Cargo manifest, lockfile, fixture data and sibling crates
as the live test. The second run exercises the current 19-slot report.
[Selected output](offline.log) records both runs.

These checks cover static bindings and synthetic materialized inputs.
There is no captured execution, live checkpoint, state-transition validation,
byte identity claim or gate change. The next comparison requires actual
authorized guard state and a same-height reference tree. No local timer
values or sampling defaults substitute for those inputs.
