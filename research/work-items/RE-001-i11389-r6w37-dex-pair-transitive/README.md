# RE-001 #11389 #3929: pair serializer transitive call identity

Worker 37; DEX registry research allocation, vendored dependency code.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses. Static analysis only.

## Bounded question and new observations

The prior packet at commit `0538f4f49e9305caed1ff1308826f3afcce70579`
resolved the direct callees of `0x4125e20`, leaving the transitive calls of
`collect_seq` unresolved. This packet follows that next gap, using coordinator
snapshot `b659f4b9efc79b7f76fd80ae79360d08b696bdea`. The previous packets are
preserved in Git history; they are not rewritten or copied into this packet.
The snapshot already registers all four bodies studied here and the previous
`0x4125e20` copy. There is no new coverage or acceptance-gate claim.

| Caller | Displacement offset | Actual destination | Compiler-supported role |
| --- | --- | --- | --- |
| `0x4154e10` | 348 | `0x41c02e0` | Serde pair `Serialize::serialize` |
| `0x4154e10` | 502 | `0x41c02e0` | same pair serializer |
| `0x41c02e0` | 297 | `0x3d50f20` | rmp `write_sint` |
| `0x41c02e0` | 320 | `0x41d4150` | rmp-serde `SerializeTuple::end` |

The two remaining masks in the 799-byte `collect_seq` body both lead to the
same complete 536-byte pair serializer. That copy uses batch-8's compiled
source at offset 5708, with the same source hash as the `0x5316400` seed.
The seed's named relocation symbols independently supply roles for the
pair's two differing direct callees. Their full bodies are compared to the
separately retained compiler outputs, not inferred from the call addresses.
The 1,127-byte `write_sint` body is raw-equal. The 324-byte tuple-end body,
pair body and collect-sequence body remain relocation-qualified only.

All four boundaries are reparsed from actual `.eh_frame` FDEs and checked
inside `.text`; every checked call starts on a decoded instruction boundary.
`observations.json` retains full source and target bytes, raw comparison
results and difference offsets, disassembly, original registry rows and
masks, seed symbols, file offsets, and SHA-256 pins for all inputs.
No new masking, byte placement, synthetic source, or target execution occurs.

## Replay and controls

From repository root, no required arguments:

```
python3 -B research/work-items/RE-001-i11389-r6w37-dex-pair-transitive/replay.py
(cd research/work-items/RE-001-i11389-r6w37-dex-pair-transitive && sha256sum -c MANIFEST.sha256)
```

Requires the recorded repository evidence and target, Python, pyelftools and
Capstone. Reads live inputs and compares their hashes and output to the frozen
record; later input drift fails instead of silently changing the result.
`--write` explicitly regenerates observations and is not used for verification.
The replay is independently written and does not invoke the previous replay.

32 negative controls reject four changed call displacements, four changed call
opcodes, four shifted starts, four shortened FDE ends, eight raw endpoint-byte
changes, four unmasked opcode changes, and four truncated bodies. Each changed
call displacement is first required to PASS the original masked comparator,
then required to FAIL destination validation. These controls show why the new
edge evidence is distinct from the prior masked body matches. Raw endpoint
controls also authenticate a tail byte when it falls inside a relocation.

## Inferences and limits

Pair serialization and signed-integer/tuple-end callee roles are supported by
licensed compiler provenance and full-body comparisons. Generic arguments,
first-party DEX ownership, and original source spelling are not established.
The DEX label is a research allocation inherited from the seed, not ownership
proof. The signed encoder's registry label says rmp 0.8.15 while its linked
source provenance says 0.8.14; both original fields are preserved. This packet
establishes body identity, not a new resolution of that version discrepancy.

No fresh Rust build or behavioral execution is claimed. The existing licensed
Rust compiler outputs are reused with hashes. Remaining tuple-end relocations,
other pair references, GOT/import identity, data, exception tables, transitive
helpers, integrated build and whole-component equivalence remain open. The
next bounded gap is the tuple-end body's residual relocation destinations.

## Validation

`replay.log` records four complete-body comparisons and all 32 controls.
`focused-tests.log` records 20 passing FDE tests and four passing byte-progress
tests (24 total).
`environment.json` records the installed tool versions.
`validation.log` records `make doctor verify`: doctor reports static analysis
ready and exact rebuild unavailable; verify authenticates artifacts/imports
but fails on the pre-existing packet digest mismatch for
`src/clearinghouse/src/margin_tiers.rs`. That file is outside this packet and
is unchanged. No broad suite or catalogue success is claimed. No inventory,
literal analysis, registry, pins, shared tooling, or source implementation is
modified. Manifest checking and `git diff --check` are required before commit.

## Registry replay after the snapshot

The original capture remains immutable. Its
[observations](observations.json) and full input hash inventory are
authenticated before reading the live registry. On integration base
`28db14324bba70fec04fd2692ad2adbec7958044`, 35 index or shard files
changed and 14 shards were added. The
[registry comparison](registry-replay.json) retains the changed hashes.
A second source root gave the same result.

The four full registry rows remain identical. The verifier requires
exactly one overlapping interval and one occurrence of each ID,
including rows in every listed shard. The complete row, source path,
source extent, source and target hashes, comparison evidence and
relocation pointers must still agree. The live registry must pin every
referenced file and the seed report. The replay also checks the raw
`write_sint` link record by ID, source offset, length and digest. Its
original relocation pointer was null, so that separate comparison
file was absent from the old input list.

The archived selection and the current selection each re-run all four
body comparisons, four call checks and 32 corruption controls.
Another 33 controls reject missing rows, overlaps, duplicate IDs,
changed body hashes, shifted source offsets, replaced relocation
references and broken source, evidence or seed pins. All non-registry
hashes remain mandatory. Unrelated registry entries can evolve.
The original Git snapshot is absent from this shallow checkout.
Its complete registry files cannot be rehashed here. The archived
rows and hash list remain part of the exact historical report.

The normal command is unchanged. `--write` now saves fresh input
hashes, results and changed registry paths to the ignored file
`work/dex-pair-transitive/observations.json` and preserves the packet.
Both roots passed as did 20 FDE tests and eight byte-progress tests.
These checks make no new coverage claim.
