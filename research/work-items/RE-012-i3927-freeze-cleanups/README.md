# RE-012 #3927 freeze writer cleanup graph

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c25d6520860`. Static only. No captured executable ran.

Can the freeze writer use a single set of Rust types that accounts for
the cleanup of its input, discarded block data, retained replies and timed
return? The [probe](owners.rs) produces all 13 cleanup bodies together.
[Placement](records.json) matches 2,276 bytes after 76 relocations, all
13 unwind comparisons and the separate 52-byte reply table. These bodies
already have windows. The writer remains unmatched. No new coverage or
identity claim follows.

## What changed in the model

[Wave 34](../RE-012-node115-node-runtime-profiled-locks-wave34/) uses a
168-byte apply result and a vector of 24-byte event rows. The
[timed return path](../RE-012-i3927-freeze-return-115/) writes through
offset 248. The rebuilt layout uses the 256-byte
[ABCI result](../RE-009-node115-apply-block/), including a 128-byte optional
saved value. The writer takes the vector at +24. Each 56-byte row holds
a vector of 64-byte replies at +32. The first vector instead owns 360-byte
receipts. The three history descriptors at +48 use 304, 104 and 104-byte
rows. Treating both receipt widths as the same type would give the wrong
stride for one destruction loop.

The [batch probe](../RE-009-node115-abci-hash-batch-identity/live/src/main.rs)
supplies the 112-byte input model. The
[round outcome](../RE-009-node115-abci-round-outcome-map/probe/outcomes.rs)
and [history](../RE-009-node115-abci-history-split-off/probe/round.rs)
probes supply the result variants and row shapes. Names are inferred.
The two history sides have distinct type parameters to keep their vector
drops separate. Both opaque inner drops are bound to 0x5b0d830. The
elements, application operation, 240-byte head and input error payload
retain stand-ins. In particular the probe's Check destructor is 205 bytes
against 488 at 0x5b1b250. Its caller matches under the given binding.

| Ownership path | #115 cleanup entries | Bytes |
| --- | --- | ---: |
| Request closure and inner batch | 0x4f32fa0, 0x5b0c670 | 418 |
| Receipt and shorter history entry | 0x5b20c00, 0x5b1f750 | 120 |
| History and two vector drops | 0x4f33990, 0x4f2eb40, 0x4f2f830 | 885 |
| Optional saved value | 0x4f35280 | 59 |
| Replies alone, writer return and timed return | 0x4f2fd70, 0x4f30fd0, 0x4f31f60 | 258 |
| Bundle iteration and shared result dispatch | 0x5b4dae0, 0x5b232a0 | 536 |

## Comparison and limits

[build.sh](build.sh) uses a temporary copy of the wave 34 Cargo harness
and lockfile. It substitutes the ownership declarations and empty return
constructor only. Rust 1.95.0, ThinLTO, 16 codegen units, optimization
level 3, overflow checks and the existing allocator remain fixed.
[compiler.json](compiler.json) retains the bodies, symbols, relocation
records, case offsets and unwind fields. Replay ignores only a terminal
private LLVM numeric suffix on compiler names and rejects collisions.

[verify.py](verify.py) pairs the writer's direct calls by instruction
order and checks the 13 that name the modeled freeze operations.
The offsets in each triple are the compiler field, node field and
node destination. The helper comparison checks complete FDEs, writes
signed S + A − P into zero object fields, then compares [placed.bin](placed.bin)
without masks. Internal calls resolve by full symbol. External calls and
the table use observed addresses. The 13 table entries derive from PC32
relocations against the result destructor. Unwind comparisons cover range,
CFA, CIE, personality, LSDA and type references.

The original 2,261-byte writer comparison remains intact. The new writer
at 0x4fcb590 has a 0x1c8 stack frame like #115 and spans 2,250 bytes
against 2,248. Its CFA and LSDA differ. This comparison leaves the other
writer references and whole-program linking open. Matching helper code
does not prove the original type names or runtime behavior.

## Evidence

Change types: non-ui

[Offline build and comparisons](offline.log) on Linux x86-64. Replay with
Python, Capstone, rustc 1.95.0 and the locked Cargo inputs from the repository root

```sh
p=research/work-items/RE-012-i3927-freeze-cleanups
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py --only test_node_runtime_freeze_cleanups_115.py test_node_runtime_freeze_return_115.py test_node_runtime_profiled_locks_wave34_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Omit `--rebuild` for replay from the recorded compiler output. Use
`--write` to regenerate that output and both placement files. Controls
swap the two history drops and redirect the timed cleanup to a same-size
destructor. They also change a jump cell, LSDA, addend and fixed byte.
