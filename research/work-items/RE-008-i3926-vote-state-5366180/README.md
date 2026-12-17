# RE-008 / #3926 — Vote state MessagePack writers at 0x5366180–0x536bf2a

Does the clean-room Rust implementation in RE-008-node115-consensus-identity-batch-31
also account for the twelve selected state writer FDEs here? Linux x86-64 node
#115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference a9c19473ef9576689483f4613553c7abb11752a4, Rust model from 77a67aad30.
Component consensus, partial identity evidence only.

## Evidence

These are separate .eh_frame ranges within .text, in ELF VA coordinates
(file offset = VA − 0x1000). census.json records the exclusive ends, incoming
branch sites decoded from the containing FDE start, per-site outgoing
destinations, original difference offsets, hashes and ET_REL symbol names.
The table gives model interpretations. Widths describe observed code generation,
not recovered domain names.

| Start | Bytes | Incoming site | Model | Writer |
| --- | ---: | --- | --- | --- |
| 0x5366180 | 668 | 0x5322152 jump | ValueState 104/72 | buffered |
| 0x5369540 | 666 | 0x529bb40 | ValueState 32/12 | buffered |
| 0x53697e0 | 832 | 0x5322022 jump | ValueState NoVoter | vector |
| 0x5369f10 | 730 | 0x52ebd7a | UniqueKeyStateC V134 | buffered |
| 0x536a1f0 | 630 | 0x52e398a | UniqueKeyState B32 | buffered |
| 0x536a470 | 710 | 0x52b50da | UniqueKeyState UserUsd | buffered |
| 0x536a740 | 1014 | 0x52b5273 | UniqueKeyState UserUsd | vector |
| 0x536ab40 | 1062 | 0x5277453 | UniqueKeyState Hash | vector |
| 0x536af70 | 1162 | 0x5319468 | UniqueKeyState unit | vector |
| 0x536b400 | 1021 | 0x52ebef3 | UniqueKeyStateC V134 | vector |
| 0x536b800 | 664 | 0x52772ba | UniqueKeyState Hash | buffered |
| 0x536baa0 | 1162 | 0x52a7493 | UniqueKeyState unit | vector |

The two V134 writers have the same caller at 0x52eb9f0. The vector writer
calls 0x53b52a0 at 0x536b517 and starts reading the map at +0xf0 at
0x536b56c. The same enclosing-function pairing holds for UserUsd
(0x52b4d30) and Hash (0x5276f10). The B32 writer calls 0x529b7a0, which
itself calls 0x5369540. Its latter map iteration uses a 12-byte stride
(LEAs at 0x5369746 and 0x536974a multiply by 3 and 4). The 666-byte
32/20 candidate from batch 31 fails at offsets 521, 529 and 537.
The 1021-byte V134 vector symbol and the 32/12 symbol were both present
in fresh builds but absent from that packet's archived body set.

Buffered writers reference vks/hvs at 0x924e95/98 or qst/vts at 0x924e9b/9e
and Q/N at 0x9249fd/fb. Each PC32 reference is checked against the compiler's
literal contents. The vector paths inline stores, e.g. 0x536b475 writes
0x7371 and 0x536b55e writes 0x7476. The pairing of these keys with the
QuorumStatus layout and sequence iteration supports consensus vote tracker
ownership, consistent with RE-008-alt-vote-trackers. Generic use outside
consensus remains possible.

## Reproduce

Run from the repository root on Linux with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and Rust 1.95.0. Builds use the existing locked MIT harness,
vendored dependencies, opt-level 3, overflow checks, ThinLTO and 16 codegen
units. No binary is run. Use fresh directories under work for each build.

```sh
d=research/work-items/RE-008-i3926-vote-state-5366180
h=research/work-items/RE-008-node115-consensus-identity-batch-31/harness
for n in 1 2; do
    base=$(mktemp -d "$PWD/work/vote.XXXXXXXX")
    CARGO_HOME="$base/home" CARGO_TARGET_DIR="$base/out" RUSTFLAGS=-Csave-temps \
        cargo +1.95.0 build -j5 --offline --release --locked \
        --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
    python3 -B "$d/census.py" "$base/out"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Implementation and comparison

The two rebuilds agree on bodies.bin and census.json (offline.log). Whole
STT_FUNC extents only. 9,876/10,321 raw bytes equal, zero raw-equal windows.
All 9,777 bytes outside 136 four-byte PC32, PLT32 or GOTPCREL object fields
match across 12 ranges. No adjustment for instructions, branches within
the function or padding. Each comparison rejects truncation and first,
middle and last unmasked byte flips. The two unit instances share one source
body but have different collect_seq destinations (0x52e5e60 and 0x52d89f0).
The 11 distinct source bodies occupy 9,159 bytes and each target VA is
counted once. Multiple matching symbols in a build are alternatives only.

## Registration after reconciliation

At b0289aa420 the exact-copies shard owns 0x53697e0, 0x536ab40, 0x536af70
and 0x536baa0. The differing-callees shard owns seven more, including the
buffered V134 parent. The earlier eight-window registration was rejected
for overlap. Retain these eleven independent comparisons and their helper
bindings as evidence only. At 6ea16226ba a concurrent registration
(node115-re008-vote-tracker-rmp-536b400) also covers 0x536b400, so this
packet registers no windows. The vector V134 comparison independently gives
984/1,021 raw equal and 973/973 equal outside twelve relocation fields.
The payload packet RE-008-i3926-global-vote-53b2db0 follows its call at
0x536b517 and the corresponding buffered call at 0x536a031.

## Results and limitations

Direct call destinations are checked as FDE starts. The indirect hash calls
use GOT 0x64e4d08 with R_X86_64_RELATIVE addend 0x2eabb50. These checks do
not establish helper identity. The payload serializers are layout models.
Full call graph, global data, vtables, relocation placement, unwind program,
LSDA and linked ELF identity remain open. No gate requested. Next test whether
the two unit-path sequence helpers differ in their nested value serializers.

## Follow-up on helper placement

With each of the two fresh build directories from above, run
`python3 -B "$d/bind.py" "$base/out"` from the repository root. The raw results
are in helpers.log. bind.py uses the Rust symbol and writer model to select
one of five previously registered linked implementations. It checks each
implementation's source hash, target hash, FDE and complete bytes, then
computes the signed displacement as destination − (field VA + 4).
The binding table was inferred from the initial xrefs. This checks consistency
with the dependency evidence and is not a blind prediction of linker placement.

| Callee | Destination | Verified E8 sites | Same-build body compared with #115 |
| --- | --- | ---: | --- |
| RawVecInner reserve slow path | 0x5963a10 | 57 | 142 bytes, all 130 outside three relocations equal |
| write_map_len | 0x57ce100 | 9 | 735 bytes, differences at +21, +23 and +24 |
| write_array_len | 0x57ceba0 | 6 | 735 bytes, differences at +21, +23 and +24 |
| write_str buffered | 0x57cf860 | 20 | 1,307 vs 1,201 bytes |
| write_str vector | 0x57cf5d0 | 1 | 532 vs 650 bytes |

All 93 displacements agree, and targeting the second byte instead fails in
each case. The 36 RMP references land on bodies independently linked in
RE-002-node115-rmp-encode-link. **The local RMP helpers fail the comparison**,
even though the parent writers qualify. The same-build check follows the
specific Rust symbol in each object relocation. The two lengths differ for
both write_str instances, so no normalization or prefix comparison is used
there. No claim about the historical dependency version follows.

This accounts for 93 of the 136 fields. The other 43 consist of 21 string
references, two indirect hex-helper references, 15 sequence calls, four
payload calls and one newtype variant call. The earlier literal and slot
checks still apply. There are no new windows or additional byte credit here.
