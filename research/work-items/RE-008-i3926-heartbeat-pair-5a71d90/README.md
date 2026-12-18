# RE-008 #3926 · Do both heartbeat projections use one key traversal?

Consensus, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c50f97b5a3204031f7cb91cc633e09974b70ca08 plus the lane's
[heartbeat collector](../RE-008-i3926-heartbeat-collect-5b72830/README.md).
Static comparison only. No gate request.

## Observations

All addresses are ELF VAs. The indirect call at 0x2e0a7f5 goes through
0x64e8718 to 0x5a71d90. The 141-byte producer forms a capture from
owner +0x148 at 0x5a71db2 and puts it after 72 iterator bytes at
0x5a71dee. Calls at 0x5a71e00 and 0x5a71e10 go to 0x4d55b50 and
0x4e3dfb0. The first calls 0x5b80ea0 at 0x4d55b90. The full instructions
and earlier comparison are in
[projection](../RE-008-node115-latency-ema-projection/README.md) and
[handoff](../RE-008-node115-latency-ema-projection/collector-handoff/README.md).
The latter already placed both producer and ratio collector. The registry
entry for 0x4d55b50 cites 0x5b80ea0 as a different call destination.
It covers only the builder.

The ratio collector tests the tag byte at 0x5b80eee and 0x5b80fef.
Zero skips the row. It stores 32 bytes per hit, allocating 128 bytes
on the first one. Its sibling at 0x5b72830 skips tag 3 and stores 40
bytes per hit. Each collector calls 0x5138730 three times in its text.
Both pass through reserve at 0x5963a10 to finish_grow at 0x5963650.
See census.json for each displacement offset and destination and
offline.log for the linked addresses. Both references to navigate.rs
agree in full path, line and column between the linked probe and #115.
They resolve at target 0x64a3718 (534,47) and 0x64a2068 (161,36).

## Reconstruction and comparison

The earlier fault-only build produced a 502-byte next function.
project.rs builds the ratio path with the same key, 104-byte map
value, EMA accessor and iterator specialization as the fault path.
build.sh exposes the tracker field in a private build copy, replaces
the extra contains reference with producer and leaves the classifier
logic intact. The locked base crate is unchanged. The output owner
prefix and consume are stand-ins for a result sink. The ratio uses
the existing nonnegative helper. Names and concrete Rust types are
inferences. The sibling paths constrain the shared map shape, without
establishing the identity of a live map instance.

Two fresh builds give the same unlinked bytes and records. Each row
covers one complete .text FDE and STT_FUNC. The registration includes
only the first two rows, with the collector attributed to rust-alloc.
The other rows check callees or prior work without extra credit.

| FDE start..end exclusive | Rust role | Raw equal / bytes | Equal outside fields | Object and linked unwind |
| --- | --- | --- | --- | --- |
| 0x5a71d90..0x5a71e1d | producer | 133/141 | 133/133 | equal |
| 0x5b80ea0..0x5b810ce | ratio collector | 522/558 | 518/518 | equal |
| 0x5b72830..0x5b72b2e | fault collector | 730/766 | 726/726 | padding |
| 0x5138730..0x5138946 | shared iterator | 518/534 | 518/518 | equal |
| 0x5963a10..0x5963a9e | reserve | 132/142 | 130/130 | equal |
| 0x5963650..0x5963739 | finish_grow | 221/233 | 217/217 | equal |

The sole masks are compiler relocation fields of width four with
addend -4, kinds 2 PC32, 4 PLT32 and 9 GOTPCREL. bodies.bin contains
the first two unlinked functions in order. Substituting the decoded
target displacements gives complete equality for all six. The check
also follows local direct calls to their symbols, resolves allocator
slots, checks both resume PLTs and reads the iterator's location data.
Each redirected operand survives masking but fails placement. Flipping
one bit per byte fails placement and fails qualification outside fields.
Short bodies, a truncated LSDA in each frame with sites and the 502-byte
iterator from 16 units serve as negative controls. Unwind comparison
uses tools/unwind_compare_115.py with resolved references. The fault
collector has four extra trailing zero CFA bytes in this combined build.

## Reproduce

Run at repository root with empty work/b11-1 and work/b11-2 paths
(absent before building). The shared dependencies build offline with
four jobs. The probes use rustc 1.95.0, ThinLTO, optimization level 3,
overflow checks, five or sixteen units, inline threshold 100 and
import limit 60. No captured or probe executable is run. offline.log
contains versions, build input digests and both comparator outputs.

```sh
d=research/work-items/RE-008-i3926-heartbeat-pair-5a71d90
for n in 1 2; do
    bash "$d/build.sh" "work/b11-$n"
    python3 -B "$d/census.py" "work/b11-$n"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Open questions

The builder is 692 vs 354 bytes and consume is 776 vs 630. The two
per-key functions are 269 vs 568 (ratio) and 908 vs 1194 (fault).
This build shares an out-of-line lookup. Test whether the two calls
can both inline while retaining the shared iterator. Allocator and
panic internals, complete caller ownership, data, vtables, link layout,
whole ELF and runtime equivalence remain open.
