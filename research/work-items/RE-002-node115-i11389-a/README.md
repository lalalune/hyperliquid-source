# RE-002 #11389 · Borrowed FeeRateMapSerde writer

Can an independent four-f64 specialization close the 487 versus 676 byte
extent mismatch on Linux x86-64 node #115? Base 45bdeafe4ff102700e1fd6186ba8396f6b380345.
Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: [RE-004](../RE-004-fees-rate-tuple/README.md) already
identified both writers and their helpers. The [ABCI packet](../RE-001-i3929-w14n9-abci-newtype-cfg/README.md)
established the borrowed CFG. Main still lists node115-fees-rate-tuple-52f88e0
as extent-mismatch. This packet supplies the complete compiled replacement
for that row in [candidate.json](candidate.json). It adds no new address.
The supplied lalalune issue is still valid. The catalogue now records
60,138 of 60,200 qualified dependency windows for vendored-crates, plus
separate unequal extents. The supplied earlier totals are stale.

Test results: Run from repository root with work/index/node-115-fde.tsv present.

```sh
make doctor
make verify
bash research/work-items/RE-002-node115-i11389-a/replay.sh
```

Doctor ran, Ghidra absent. Verification passed artifact signatures and
imports then stopped on the pre-existing tools/elf_index.py packet digest.
The standalone replay uses rustc 1.95.0 (59807616e), LLVM 22.1.2, cargo
1.95.0 (f2d3ce0bd), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32.
It makes a fresh work directory, copies the repository's MIT rmp 0.8.15
and rmp-serde 1.3.0, exposes FallibleWriter in the temporary copy and
appends fee.rs inside encode for access to private tuple state. Other
dependencies including serde 1.0.229 come from src/node-runtime/vendor.
See replay.sh for the locked offline cargo commands, two jobs, release
opt-level 3, overflow checks, ThinLTO, default CGUs and saved objects.
The other exports in lib.rs share vector growth and serializer generics
to influence inlining. They carry no node identity claims.

Runtime logs: [offline comparison and controls](offline.log). The independent
Rust test compares the generic specialization on Vec with Serde's newtype
path for 39 capacities, three byte modes and three names, checking the
extension error and four big-endian float bit patterns. The borrowed
FallibleWriter specialization is checked statically. No node execution.

## Observations

The caller at 0x5496770 loads FeeRateMapSerde from 0x929be6 and calls
0x52f88e0 at 0x549686f. The indexed and directly decoded FDE at 0xf6643c
ends at 0x52f8b84. Its 155 instructions occupy 676 bytes. The post-ThinLTO
fee STT_FUNC has 638 equal bytes raw. The comparator takes ten PLT32
calls and one PC32 literal from ELF RELA entries, with four-byte signed
fields computed as S - 4 - P. It uses the prior RE-004 assignments for
write_f64, Tuple::end and the two growth helpers, also registered at
0x4e380c0, 0x5324f50, 0x5963650 and 0x5963a10. It checks both copies
of the 21-byte error literal. No target operand supplies displacement
bytes. [raw.bin](raw.bin) and [placed.bin](placed.bin) retain both stages.
All 676 placed bytes agree with no masks. Replay rejects truncation,
each field displaced by eight and a low-bit change at each target offset.

## Inference and limits

ForceAll probes the first value before emitting the fixarray header.
An f64 cannot fill a byte buffer. The specialization models that fallback
by retiring an empty buffer before Tuple::end. Directly constructing
the final None state gave 658 bytes, omitting the pointer and length
stores. This construction explains the observed code generation without
identifying the original source. The helper placements use existing
observations, not independent predictions of link layout. No transitive
helper, allocation-failure execution, vtable, whole-ELF or behavior
claim follows. The owned 772-byte writer remains a separate next step.
Registry replacement, catalogue regeneration and gates remain with review.
