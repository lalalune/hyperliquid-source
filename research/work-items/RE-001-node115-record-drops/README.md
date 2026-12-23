# RE-001 #3929 · Database record cleanup under two ABCI roots

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. Static analysis and offline builds.
Registry baseline 2a6a8456035edce8018bdf127da070c4a8f8ebea, with the
[leaf](../RE-001-node115-leaf-receivers/README.md) and
[field](../RE-001-node115-bound-fields/README.md) increments and the four
dependency windows here. First-party counts remain provisional.

## Evidence

Two field-zero descriptors have size 6976 and alignment 8. Both table
references and all three relative pointer slots are checked in the ELF.

| Visitor site | Descriptor | Drop FDE, end exclusive | Projection | Constructor |
|---|---|---|---|---|
| 0x2a1ac66 | 0x64452b8 | 0x29ed6a0..0x29ed871 | 0x282bd80 | 0x282bd30 |
| 0x566ff36 | 0x64ab728 | 0x56359d0..0x5635ba1 | 0x5209100 | 0x52090b0 |

Each drop processes offsets 0, 0x908 and 0x1210, then decrements the
shared handle at 0x1b18. The last field at 0x1b20 either frees storage
with stride 64 or consumes tree nodes. These boundaries agree with the
[three projections](../RE-009-node115-abci-record-projection/README.md)
and [database load cleanup](../RE-009-node115-loaded-evm-tables/README.md).
The path via 0x64e6ec8 reaches 0x457c3f0..0x457c469. It releases the
allocation's first buffer, calls 0x392e540 at +40, then releases the
64-byte allocation on the last weak reference. The map loads its database
release through 0x64e20f0, the same slot as the row drops.

At displacement fields +63 and +335 the first parent refers to 0x29ed880
(360 bytes) while the other refers to 0x5635ef0 (161). The latter calls
0x563a7f0. Both routes reach 0x14c3950, 0x1533e80 and 0x14c4d00 and both
invoke the registration release at 0x1570bf0. The operands distinguish
the two parents among all 35 FDEs of length 465. Only the hub matches
among 1,590 FDEs of length 121.

## Implementation and comparison

[record.rs](record.rs) and [dep.rs](dep.rs) model layout and destructor
order. Prefix, writer, pending tree, three hash payloads and a shared
hub are interpretations. The writer has a niche-bearing buffer and an
opaque cleanup boundary. The database release is also external. These
compile-only models have unresolved symbols and must not be executed.
The type names, map key and value types, and the unobserved bytes of
the writer and database are not recovered. The iterator export keeps
the tree traversal observable to the optimizer.

| New window | Object length | Raw equal | Fixed equal | RELA fields | Dependency |
|---|---:|---:|---:|---:|---|
| 0x29ed6a0 | 465 | 394 | 389 | 19 | rust-core |
| 0x56359d0 | 465 | 402 | 389 | 19 | rust-core |
| 0x457c3f0 | 121 | 101 | 101 | 5 | rust-alloc |
| 0x5635bb0 | 827 | 744 | 719 | 27 | rust-core |

Main registered 0x457c3f0 first (RE-001-i3929-arc-byte-option), so this packet
keeps its comparison of that body but registers only the other three extents.

[engine.rs](engine.rs) follows the field order in the MIT
[alternate EVM model](../RE-011-alt-evm-decoders/harness/l/src/node.rs)
and uses the locked bytes crate. The vtable at 0x64a8520 links the
9,944-byte receiver's drop, 0x566ff20 visitor and 0x566fe80 constructor.
The model checks all 15 offsets. Grouping the block and adjacent
16-byte option keeps the header at 6976. Separate fields put the
option there instead and differed at seven fixed bytes. The grouping
and niche-bearing storage stand-ins are layout hypotheses.

At an LLVM inline threshold of 200, the outer object directly references
the same 465-byte record symbol at +15, with matching object bytes and
operand symbols. Header and token paths call the Bytes table via +32 at
0x5635bdf, 0x5635c81 and 0x5635ec0. Concrete runtime table selection,
the block body and block context releases remain external. Another
direct reference at 0x55f3c7c reaches 0x56359d0 from the still open
40,220-byte FDE 0x55ea030. The threshold is a probe setting.

All four use 16 CGUs. Keeping the three tables and hub together in
`Current` recovers the unwind path. An exploratory flat layout produced
459 bytes. At two CGUs the parent still has 465 bytes but the second
allocator field is at 175 instead of 242, and the hub has 307 bytes.
The two-CGU build reproduces the 849-byte tree drops and 938-byte
iterators. A separate two-CGU build exposing all four row shapes allows
selection by the **called tree symbol**. The 16-CGU tree drops differ
in register moves. These are separate compiler observations. No one
image is claimed to reproduce all calls.

[check.py](check.py) compares full STT_FUNC bodies against FDEs. Only
four-byte object RELA fields with addend -4 are masked (PC32, PLT32,
GOTPCREL). The checker binds every operand, checks GOT pointees and
compares both B-tree panic Locations down to source bytes, lines and
columns in navigate.rs. It checks CIE, CFA instructions, LSDA and
unwind extent, allowing zero CFA padding and the symbolic personality
versus 0x5cad7b0. It rejects a shortened frame, changed first byte
and each one-bit operand redirect even when the masked bytes match.
The `.llvm.` suffix is omitted for cross-build symbol lookup.

[census.json](census.json) stores raw instructions, references, frames
and comparisons. [bodies.bin](bodies.bin) contains the four unplaced
bodies. The other 52 unplaced bodies are hex in the census. The 56
comparisons cover 19,411 bytes, 17,889 raw equal, all 17,695 fixed bytes
equal, and 429 operands. [offline.log](offline.log) records VA, CGUs,
length, raw equal, fixed equal, field count and frame differences.
Two builds reproduce these outputs. Existing comparisons receive no
additional registration.

## Eight-component inventory

The 153-byte body scan finds 31 physical starts, one fixed-byte family
and 25 distinct reference bindings. Nine writer targets and eleven
tree targets occur. Each normal and unwind tree pair agrees. All 31
reach the same database Arc release. [shared.tsv](shared.tsv) joins the
compiled symbols and operand evidence in the census to registry IDs,
incoming sites by containing FDE, relative pointers and copy groups.
I classify these as shared core drop glue. This removes 25 node-runtime
and four storage allocations from the proposed first-party inventory.
Two EVM allocations lie outside this inventory. Existing registry
labels are preserved, including writer labels still needing review.

[members.tsv](members.tsv) counts each retained start once, with extent,
basis, status, registration or earlier evidence, and both grouping keys.
The replay emits the incoming FDEs, outgoing sites, relative slots,
Locations, literals and entries in edges.jsonl. Its digest is in
[inventory.log](inventory.log). Aligned includes flagged raw comparisons
where a prior or placed candidate warrants review.

| Component | Proposed physical starts | Aligned | Outside aligned |
|---|---:|---:|---:|
| Foundation | 6270 | 6152 | 118 |
| Serialization | 193 | 193 | 0 |
| Storage | 124 | 124 | 0 |
| Transport | 254 | 243 | 11 |
| Node runtime | 704 | 648 | 56 |
| Consensus | 738 | 696 | 42 |
| ABCI | 2342 | 2324 | 18 |
| Constants | 45 | 45 | 0 |
| Total | 10670 | 10425 | 245 |

This snapshot takes the 77 existing jumps and both upper visitors from
the published registry. It adds one terminal, fourteen visitors and four
dependency windows, so the earlier packets' historical deltas must not
be added again. The serialization row includes the TCP greeting at
0x2cd8270. The three foundation starts 0x2c7e4d0, 0x57d1dc0 and
0x57d2200 are now compared. The three ABCI root callers remain open.
The graph has 11,017 unresolved references and 7,021 indirect sites,
which can overlap and do not imply that many additional functions.

Aligned splits into 539 raw, 974 flagged raw and 8,912 relocation-only.
The remaining 245 consist of 25 previous comparisons, 20 unequal extents,
two placement holds and 198 open. The 991 unregistered external targets,
unresolved indirect dispatch, data, non-FDE code and ownership questions
prevent a full denominator or identity claim. No progress change requested.
Next resolve the other unassigned field drops at 0x3d11ee0, 0x44e13c0
and 0x44e2170, and distinguish the nine writers' own source ownership.

## Reproduce

Repository root, Bash, Linux x86-64, rustc 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Use the existing locked offline
allocator build and retain Git history. The inventory replays the
earlier leaf snapshot internally before reading the newer allocation.

```bash
set -euo pipefail
p=research/work-items/RE-001-node115-record-drops
w=$(mktemp -d work/record.XXXXXX)
mkdir "$w/old" "$w/base"
git archive a2810ac4bbf66bd99ac431ceeb21d531f47a3b81 research/byte-windows{,.json} | tar -x -C "$w/old"
git archive 2a6a8456035edce8018bdf127da070c4a8f8ebea research/byte-windows{,.json} | tar -x -C "$w/base"
for i in a b; do
    bash research/work-items/RE-001-node115-driver-timing/build.sh "$w/timing-$i" "$w/deps-$i"
    bash research/work-items/RE-001-node115-leaf-receivers/build.sh "$w/leaf-$i" "$w/owned-$i"
    bash "$p/build.sh" "$w/deps-$i" "$w/out-$i" "$w/leaf-$i"
    python3 -B "$p/check.py" "$w/out-$i" | diff -u "$p/offline.log" -
done
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
python3 -B "$p/inventory.py" "$w/old" "$w/base" "$w/out" | diff -u "$p/inventory.log" -
for f in members.tsv shared.tsv; do cmp "$w/out/$f" "$p/$f"; done
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
python3 -B -m pytest -q tests/test_fde_extents.py tests/test_register_census_delta.py tests/test_byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify reproduce catalogue-check
```

Initial generation uses check.py with --write after the object directory
and register.py --register before make catalogue.
