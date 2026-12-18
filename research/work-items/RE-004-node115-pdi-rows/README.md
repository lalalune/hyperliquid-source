# RE-004 #3908 · Asset row count entering the PDI collector

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Base 06fa77ca05. Addresses below are ELF VAs.

## Result and extent

The [whole-assets work](../RE-004-node115-whole-assets-proof/) left the
source of the range end open. At 0x2be0874 the end is the length of the
selected asset row vector. It comes from the original record at +16,
through a deep copy. The vector's capacity can differ from that length.
This packet resolves that input for this call site only.

| Complete FDE (exclusive end) | Raw equal | RELA | Role |
| --- | ---: | ---: | --- |
| 0x23225a0..0x2322708 | 332/360 | 7 | clone the 32-byte rows |
| 0x2312610..0x2312688 | 112/120 | 2 | release an initialized prefix |

Two builds agree on both full functions, all placements, CFI excluding
trailing zero padding and LSDA call-site tables. The clone has a
single matching shape across .text and one direct call found at
0x2cd3b89. Only the clone is submitted as an assets window. The
cleanup is shared vector drop glue. No new credit for that or the
parent. No change to acceptance gates.

## Trace

[The record](census.json) preserves the instruction bytes and operands
for 22 observations, frame bounds, direct calls, STT_FUNC comparisons,
raw control body and masks. The observed sequence on the normal path is

1. In the FDE 0x2bdf8f0..0x2beafa1, 0x2be07fa loads the vector base
   at +0x7c8. At 0x2be0830 the loop multiplies the index by 0x510 and
   passes the resulting record address to 0x2cd3b70, output at rsp+0x60.
2. In 0x2cd3b70..0x2cd3cf7, 0x2cd3b89 calls 0x23225a0 with the same
   source and local output at its own rsp+0x40. The clone reads
   [rsi+16] at 0x23225b3, allocates 32 bytes per nonempty vector
   element and writes the length at +16 at 0x23226aa. Zero length
   selects capacity zero and sentinel 8. Nonempty row strings allocate
   their exact length, empty ones use sentinel 1. The remaining copied
   fields occupy +24..27, +28 and +29. No requirement on padding.
3. The parent reads its local rsp+0x50 and stores output+16 at
   0x2cd3c84. It also transfers input+80 to output+80. Back in the
   caller, 0x2be0848 reads rsp+0x70. The tuple assembled at rsp+0x3f0
   contains the cloned record address, zero, and that length. The
   [PDI collector](../RE-004-node115-pdi-collectors/) at 0x22b3160 uses
   the +80 word in the checked multiplication by 10,000.
4. In the row clone, the exception range +302..316 lands at +334.
   At 0x23226f1 the number of completed rows becomes the drop length.
   0x23226fb calls the separately compared 0x2312610. It frees nonzero
   string capacities and the outer allocation using capacity times 32.
   The caller then resumes unwinding. The linked Rust edge is checked.

## Checks and limits

[rows.rs](rows.rs) models the observed copy order and uses a borrowed
Vec to preserve the input header ABI. The field names are projections.
The source uses the same allocator model as the PDI collectors.
The tests check a reserved empty vector and an overallocated three-row
vector with empty, nonempty and multibyte strings, maximum numeric
fields, exact capacities and independently mutable storage.
Four codegen units instead of one produce 425 bytes. The two positive
objects use one unit, ThinLTO, optimization level 3 and overflow checks.
The comparison masks only the compiler's four-byte PLT32 and GOTPCREL
operands. It validates symbol roles and actual slots, applies S+A-P and
checks all bytes, including corrupt placement and byte controls via
the repository section verifier. [bodies.bin](bodies.bin) stores the
unplaced Rust functions in table order. [offline.log](offline.log)
includes tool versions, input hashes, tests and measurements.

The parent remains unmatched. A separate projection with a deque or
tree map produced 387 bytes instead of 391, with different branch
layout. Its map clones at 0x2469120 and 0x24ef570, source field types,
other inputs at 0x2c3019e and 0x2913ee4, integrated linkage,
personality and whole-image unwind placement remain open. No vtable
dispatch observed in the compared pair. Neither captured ELF ran.

## Replay

Run in the repository root on Linux x86-64. Only the synthetic Rust
tests execute. The allocator comes from the existing decimal lockfile.

```sh
p=research/work-items/RE-004-node115-pdi-rows
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-asset-decimals/harness/Cargo.toml
bash "$p/replay.sh" >work/rows-replay.log
diff -u "$p/offline.log" work/rows-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x23225a0 --stop-address=0x2322708 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2312610 --stop-address=0x2312688 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2cd3b70 --stop-address=0x2cd3cf7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2be07a4 --stop-address=0x2be0879 artifacts/node/115/hl-node
make verify catalogue-check
```

To register once on the pre-registration base, run the existing driver
and regenerate the catalogue.

```sh
python3 -B -c 'import runpy,sys; sys.path.insert(0,sys.argv[1]); import census; runpy.run_path(str(census.DRIVER))' "$p"
make catalogue
```
