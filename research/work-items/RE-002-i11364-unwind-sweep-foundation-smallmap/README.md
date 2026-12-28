# RE-001 #3906 and RE-002 #11364 · Six SmallMap constructors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. Changes are in this packet,
`tests/test_foundation_smallmap_frames_115.py`, the README and generated catalogue.

## Question and evidence

Which map constructors can share a single Rust implementation and still
reproduce the target's cleanup behavior? The combined source uses one
stable sort, an adjacent-key duplicate check and a storage choice at 64
rows. It reproduces six entire functions across two compiler configurations.
The same comparisons cover 40 of 41 directly referenced Rust helpers.
All addresses below are ELF virtual addresses. The types describe models
inferred from caller paths, strides, helper names and cleanup behavior.

| Constructor | Bytes | Model | Row bytes | Caller sites | Codegen units |
| --- | ---: | --- | ---: | ---: | ---: |
| 0x2da0720 | 429 | [String → User](../RE-001-node115-user-builders-2da0720/) | 48 | 5 | 3 |
| 0x2da2310 | 432 | [String → reference oracle change](../RE-001-node115-oracle-builder-2da2310/) | 72 | 9 | 3 |
| 0x2da7d40 | 462 | [Spot → optional range](../RE-001-node115-range-builder-2da7d40/) | 40 | 5 | 3 |
| 0x2daa670 | 543 | [Address → pending transactions](../RE-001-node115-mempool-builder-2daa670/) | 48 | 5 | 10 |
| 0x2dae0d0 | 428 | [Perp → annotation](../RE-001-node115-annotation-builder-2dae0d0/) | 120 | 5 | 3 |
| 0x2dae7c0 | 429 | [TokenName → User](../RE-001-node115-user-builders-2da0720/) | 48 | 5 | 3 |

The replay checks 34 direct calls decoded from the respective caller FDEs.
The user constructors have the same unplaced bytes and two different sets
of seven Rust helper symbols. Their drift-sort slots at 0x64e8258 and
0x64e8628 point to 0x3700060 and 0x36e70b0. Both complete sort functions
match. Swapping the helper symbols between the two rows fails.

All six bodies compare the length against 21 before the large sort and
against 64 before selecting storage. They use a deque through 64 and a
tree above it. Synthetic Rust tests exercise lengths 0, 1, 2, 19–22,
63–66 and 129, excess capacity, descending input and duplicate keys
originally at opposite ends. Tests use empty pending lists and absent
ranges. They do not establish the contents of a nonempty transaction
or the original source names.

## Cleanup observations and limits

The three-unit pending constructor has the right extent and unwind record.
It differs in six fixed bytes at offsets 137–142. At +136 it prepares a
pointer to the nested vector at row +24. The ten-unit build passes the
row itself, calls 0x2303430 on both cleanup paths and matches all 543
bytes after placement. The 195-byte row destructor also matches. The
three-unit version is retained in `records.json` as a negative control.

The remaining annotation collector at 0x23ac460 is 380 bytes in the node
and 405 in the probe. The first 357 agree outside seven displacement
fields. The target jumps to a common cleanup, calls 0x2428850 and resumes
unwinding. The probe has two cleanup calls and additional panic paths.
Both tails are in `placements.json`. The 95-byte target vector destructor
calls 0x230ac20 at displacement field +36. In the collector's compiler
unit the destructor has 172 bytes and two calls to the tuple destructor.
A separate 95-byte copy has a different element address calculation.
This leaves the cleanup call graph unresolved. The collector has no
verdict in this packet.

The six constructors supply 2,723 bytes, 70 operands and six new unwind
verdicts. The other 40 matches cover 10,020 bytes and 202 operands.
These helpers lie outside the frozen Foundation list and add no
Foundation progress. The full list has 4,986 exact unwind records and
261 unassessed. Seven code windows still lack a placed match. Recursive
callees, global data, allocator internals and final link identity remain
open. No gate changed.

## Reproduce

From the repository root with Rust 1.95.0 and the local dependencies:

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-smallmap
root=$(mktemp -d "$PWD/work/small-rows.XXXXXXXX")
bash "$p/build.sh" "$root"
python3 -B "$p/replay.py" --objects "$root"
python3 -B "$p/replay.py"
python3 -B -m unittest tests/test_foundation_smallmap_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`build.sh` uses the locked spot-order and mempool harnesses for real
dependencies. The three-unit object and ten-unit library share the
compact, user, oracle, annotation, pending and range roots. As in the
[text probe](../RE-001-node115-text-builders-2dacee0/), the constructor
uses adjacent array windows. The ten-unit library uses LLVM inlining
threshold 205. The four-unit ThinLTO driver at that threshold supplies
the collectors and most drift sorts. The pending sort uses the default
threshold and the annotation sort uses an eight-unit map-only visitor.
These are compile-only probes. Only the separate synthetic tests run.

`records.json` contains unplaced code, aliases, ELF operands, source FDE
lengths and decoded unwind fields. Repeated copies must agree. Labels
omit LLVM promotion suffixes. Matching the Cargo visitor to the rustc
model ignores the small_map crate disambiguator in the name only.
The replay verifies exact compiler and target unwind fields, including
CFA instructions and exception data, before emitting the six rows in
`results.tsv`. Placement uses the observed node destinations at decoded
four-byte PLT32 and GOTPCREL operands with addend −4. It checks GOT
bindings and all remaining bytes without instruction or padding masks.
`placements.json` records each destination, placed hash and negative
comparison. Neither the original compiler profile nor the entire node
is inferred from these matches.
