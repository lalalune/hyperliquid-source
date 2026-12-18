# RE-001 #3906 foundation — borrowing the inserted L1Map entry

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 0da893542a. Can one vacant-insertion path explain the two
snapshot sinks and eliminate two earlier stack mismatches? Three selected
relocation-qualified windows, 4,707 bytes, 4,464 raw equal. No gate change.

## Reproduce

Run from the repository root in fresh directories on Linux x86-64. The
scripts use Python 3.12.3 with Capstone 5.0.7 and pyelftools 0.33, GNU
readelf and rustc 1.95.0 (LLVM 22.1.2). Build flags are in build.sh.
The Rust probes use std and the repository allocator model. Linking with
unresolved references only drives ThinLTO. Never run the linked files.
Only saved post-ThinLTO ELF objects enter the comparison.

```sh
p=research/work-items/RE-001-foundation-insert-2dc2a60
for i in 1 2; do
    bash "$p/build.sh" work/paired$i
    bash "$p/build.sh" work/negative$i negative
done
python3 "$p/census.py" work/paired1 work/paired2 > work/paired.log
python3 "$p/census.py" work/negative1 work/negative2 --negative > work/rejected.log
cmp "$p/qualified.log" work/paired.log
cmp "$p/negative.log" work/rejected.log
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2dc2a60 --stop-address=0x2dc3900 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22b6770 --stop-address=0x22b6811 artifacts/node/115/hl-node
```

Initial generation used the positive census command with `--write`,
then register.py with `--write` to route the census delta to fp-foundation,
then `make catalogue`. The two logs preserve tool versions, generated Rust
hashes, full comparison hashes, direct caller bytes, unwind data and results.
census.json indexes bodies.bin, the three compiled functions with their
original relocation operands.

## Observations

All addresses are ELF VAs. Each interval is a complete .text FDE. Direct
E8 candidates were decoded from enclosing FDE starts. Indirect incoming
edges are unknown. The failure paths use "Out of bounds access" and the
Location at 0x642faf0, relocated to base/src/l1_map/entry.rs line 64
column 17. This and the compiled map operations support foundation ownership
even in snapshot producer callers.

| Interval | FDE | Direct sites | Raw / size | RELAs | Equal outside fields |
| --- | --- | --- | --- | --- | --- |
| [0x2dc2a60,0x2dc31b0) | 0x11a5134 | 0x22b67f3, 0x22b80b3 | 1773 / 1872 | 25 | 1772 / 1772 |
| [0x2dc31b0,0x2dc3900) | 0x11a5188 | 0x22b7033, 0x22b7873 | 1773 / 1872 | 25 | 1772 / 1772 |
| [0x2dbf410,0x2dbf9e5) | 0x11a4dec | 0x262b74a | 1405 / 1493 | 22 | 1405 / 1405 |
| [0x2dbf9f0,0x2dbff2e) | 0x11a4e40 | 0x2b9116f, 0x2c14944 | 1286 / 1342 | 14 | 1286 / 1286 |

At 0x22b6770 the caller moves 48 bytes to rsp+0x208 and writes
0x8000000000000000 to rsp+0x200. At 0x22b67f3 RDX points to the
three-word key and RCX to rsp+0x200. Compare RE-009-node115-snapshot-sink-key-source
and RE-009-node115-snapshot-optional-bundle for the second sink.
Both inserts compare keys via the memcmp slot 0x64dfb50. The occupied
path copies the old 72 bytes to the return buffer and replaces them
(+0x4a9 through +0x4ff). At +0x5dd the tree insertion takes its result
at rsp+0x10 and input at rsp+0xe0. The result test at +0x5f7 can lead
to the same ring bounds check as small insertion. Index equal to length
fails. On success +0x61e increments the sentinel before storing it, giving
0x8000000000000001 for absence of a previous value.

## Implementation and comparison

The MIT map source comes from RE-001-node115-foundation-l1map-insert-calls.
borrow.py specializes the unused return path of vacant insertion in a
scratch copy. Each arm borrows its own temporary occupied entry. A single
get_mut checks the selected entry. The small arm's tuple storage can then
hold the tree result on the other arm. The unchanged negative model
returns a mutable value via insert_entry().into_mut(). For the snapshots
it puts the result at rsp+0x128 and grows both functions to 1,884 bytes.

main.rs uses the MIT recursive value witnesses from
RE-009-i3910-storage-snapshot-drops-wave2. Both have two or three vectors.
The 208- and 200-byte strides give different drops. Both 952-byte cleanup
instances per sink match outside 26 fields each. Their Node168 calls,
vector cleanup calls, frees, panic and resume targets are checked.
The two insert symbols have identical unrelocated code. Changing between
them changes nine destination fields, including both drops. Cross-binding
fails. Only 0x2dc2a60 is registered. No additional helper credit.

For 0x2dbf410 the two-crate probe from RE-001-foundation-insert-2dbf410
uses a 20-byte key and BTreeSet<u64>. The old same-length candidate
differs at eight non-field bytes. For 0x2dbf9f0 the record model from
RE-001-foundation-insert-2dc4330 has a 20-byte key and 36-byte value.
The 56-byte stride and write of 2 at value offset 12 agree with a bool
niche. The old body is 1,339 bytes. The new path removes both discrepancies.
Original type names, key validity, source spelling and compiler partition
are inferences. These are isolated instantiations, with no Cargo graph.

Each comparison checks two builds, complete FUNC size, PC32, PLT32 and
GOTPCREL four-byte fields with addend -4, zero object operands and each
decoded target destination. One-byte shortening, extension and a low-bit
flip at every position fail, including mutations in relocation fields.
LSDA bytes agree. CIE comparison excludes the personality pointer. FDE
comparison covers range, augmentation length and CFI after stripping
trailing zero padding. Record lengths, CIE links, PC and LSDA pointers
are outside that equality. No vtable reference was identified in the
inserts. Whole unwind, data, linker and ELF identity remain open.

## Remaining gaps

The logs give target then compiled lengths per direct helper and non-field
differences when aligned. Across all four inserts the tree collection and
ring insert helpers are each one byte short. At 0x2481490 and 0x244ee30
the equal-sized helpers differ at 19 and 770 non-field bytes respectively.
At 0x2500360 the target is 632 bytes versus 1,821 compiled. Matching helper
bodies alone do not establish recursive call or data closure. Next isolate
the one-byte ring insert difference at 0x24c0350 as a dependency of the
snapshot path. Runtime behavior, full ownership and the component
denominator remain unproved.
