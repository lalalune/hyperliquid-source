# RE-010 #3919 | Exchange map collector helper frames

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision b0289aa4203c6d31c6bdcafc8976f37577df1459.
This checks which instances of the six default-build helper bodies belong to the
[map collector calls](../RE-010-i3919-exchange-map-cleanups/README.md) and whether
their exception metadata agrees. No new windows or gate changes.

## Evidence

ELF VAs. The body length is the complete FDE range with exclusive end given by
start plus length. Hits are placements in the entire .text section including
the selected address. Additional hits are byte sequences only. Each FDE and
its CIE are checked only at the direct call destination.

| Collector | E8 call | Helper | Inferred role | Body bytes | GOT fields | FDE bytes | Hits |
|---|---|---|---|---:|---:|---:|---:|
| 0x2cfb5e0 | 0x2cfb652 | 0x2319fe0 | dedup u64 keys | 384 | 2 | 76 | 2 |
| 0x2cfb5e0 | 0x2cfb737 | 0x2de4d20 | drop ring | 289 | 3 | 100 | 2 |
| 0x2cfb5e0 | 0x2cfb722 | 0x2ddf890 | drop vector | 124 | 2 | 76 | 9 |
| 0x2cfcf00 | 0x2cfcf66 | 0x231a5e0 | dedup String keys | 438 | 4 | 76 | 5 |
| 0x2cfcf00 | 0x2cfd044 | 0x2dda400 | drop ring | 273 | 3 | 100 | 37 |
| 0x2cfcf00 | 0x2cfd02f | 0x2e04250 | drop vector | 120 | 2 | 76 | 102 |

## Implementation and comparison

The parent probe's two locked Rust crates produce both collectors and all
six helper specializations. The previous comparison checked two default
dedup bodies outside relocations. Here two default builds agree on all
six helper bodies, symbols, relocation records, CIEs and frames. Using the
ExtTSP collector's relocation symbols to select the same default helper
requires reversing the VecDeque and Vec call indices. For local symbols
the defining section must be in the collector's own codegen unit.

For each unlinked helper, place R_X86_64_GOTPCREL as slot - 4 - field VA.
Use the unique GLOB_DAT named bcmp and the unique RELATIVE to 0x635de30
(the parent probe's sized-free binding). This assumes that allocator
identity. The slots are 0x64df9f8 and 0x64df4a0. No instruction masks
remain after placement. All 1,628 placed bytes match across six functions.
For each possible location with the unrelocated prefix, recompute the
displacements at that VA and compare the entire body. The caller's E8
destination distinguishes even the 102 occurrences of the last shape.

The six frames have a shared 24-byte zR CIE that agrees byte for byte.
Place the CIE back-reference at FDE+4 and the R_X86_64_PC32 initial
location at FDE+8 using the observed frame and CIE VAs. All 504 FDE
bytes agree, including range, augmentation length, instructions and
padding. None has an LSDA. Tests reject a bit flip at every placed code,
frame and CIE byte, a changed displacement at each of the 16 fields, a
four-byte CIE shift, a one-byte start shift and a different matching
helper address at each direct call. offline.log retains the unlinked
bytes, both frames, symbols, operands, placement hits and hashes.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2). The parent census.build function
runs cargo +1.95.0 rustc --release --offline --locked with five jobs,
ThinLTO, 16 codegen units and saved objects. Separate target directories
are default, default-repeat and a (ExtTSP). No captured or built code runs.

```sh
p=research/work-items/RE-010-i3919-exchange-collector-frames
python3 "$p/../RE-010-i3919-exchange-map-cleanups/census.py"
python3 "$p/verify.py" >work/exchange-frame-replay.log
cmp "$p/offline.log" work/exchange-frame-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Limits

This is conditional on observed layout and separate compiler configurations.
The parent ExtTSP LSDA still includes additional cleanup around dedup.
A helper without its own LSDA does not prove that it cannot unwind.
Allocator implementation, dynamic bcmp, whole-program layout, other callees
and the exchange denominator remain open. Next check whether one build can
match both collectors and the six helpers with the linked cleanup intervals.
