# RE-001 #3906 foundation — two L1Map inserts with 224-byte rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference b20e882b0f. Does one 216-byte value layout account for
the inserts at 0x2dc7250 and 0x2dc7690, including the cleanup paths?
**One registered FDE at 0x2dc7250.** The compiled layout also fits
0x2dc7690 outside relocation fields. Four destinations differ, so the
second FDE remains a control. No helper, twin or gate credit.

## Reproduce

At the repository root on Linux x86-64 with rustc 1.95.0, readelf, Python,
Capstone and pyelftools. Use fresh output directories.

```sh
p=research/work-items/RE-001-foundation-insert-2dc7250
bash "$p/build.sh" work/wide1
bash "$p/build.sh" work/wide2
python3 "$p/census.py" work/wide1 work/wide2 --qualified >work/wide.log
cmp "$p/qualified.log" work/wide.log
bash "$p/negative.sh" work/wide3
bash "$p/negative.sh" work/wide4
python3 "$p/census.py" work/wide3 work/wide4 >work/wide-negative.log
cmp "$p/offline.log" work/wide-negative.log
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2dc7250 --stop-address=0x2dc7acf artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2e02220 --stop-address=0x2e0225e artifacts/node/115/hl-node
```

The MIT probe imports the map from RE-001-node115-foundation-l1map-insert-calls
and allocator from RE-001-foundation-entry-2dba5e0. The temporary copy
splits vacant insertion into ring and tree arms with one shared row_mut.
The comparator adapts RE-001-foundation-insert-2dbe480 and uses the import
and rel32 scans of RE-008-node115-l1map-entry-layouts. No Cargo dependencies.
The link drives ThinLTO with unresolved allocator symbols allowed. Never
run the outputs. offline.log includes the compiler and Python library
versions, source and body hashes, object relocations, resolved VAs, unwind
bytes and every instruction that differs outside the fields.

## Observations

All coordinates are ELF VAs. Disassembly from each caller FDE reaches the
listed direct call. These are the rel32 hits, with indirect callers open.

| .text range | FDE | LSDA | caller start and call site |
|---|---|---|---|
| [0x2dc7250,0x2dc768f) | 0x11a5578 | 0x28227c | 0x23e88a0 at 0x23e9e9a |
| [0x2dc7690,0x2dc7acf) | 0x11a55cc | 0x2822c8 | 0x23ea310 at 0x23eb962 and 0x23fcd50 at 0x23fd0a2 |

At +0x33 the tree length is compared to 32. On a ring miss, +0x112
compares the length to 64. At +0x228 an unsigned comparison uses an
eight-byte tree key. Ring indexing multiplies by 224 at +0x356 then
adds eight. On replacement two copies of 216 bytes exchange the value.
At +0x30d the absent result writes the 64-bit word 3. The bounds failure
paths use the same message and base/src/l1_map/entry.rs:64:17 record
at 0x642faf0. See also RE-001-node115-loc-edge-2dc75c1 and
RE-001-node115-loc-edge-2dc7a01.

Both landing pads compare a 32-bit tag with 2. Equality advances the
payload address by eight before the calls at +0x40a and +0x42c.
Both 62-byte cleanup routines release a buffer at +0x30 with stride 8
and conditionally release another at +0x58 with stride 32. Both operands
in each resolve to 0x64df4a0, whose RELATIVE destination is 0x635de30.
The compiled payload drops agree outside these GOTPCREL fields, including
both early exits. The comparator rejects 62 individual byte mutations per
drop. The already recorded duplicates do not identify the nominal type.

## Interpretation and comparison

A two-valued u64 tag inside a 208-byte record permits Rust to encode
a second variant at tag 2 and Option::None at tag 3. The second variant
places the record eight bytes later. Vec and Option<Vec> model only the
observed cleanup behavior. No original names or business semantics follow.

Two fresh builds agree. For each target 984/1,087 bytes agree raw and
983/983 agree outside the 26 object RELAs. The target and build pass
tree input at rsp+8 and output at rsp+0x30. qualified.log checks each
destination and the complete canonical body, including 1,087 negative
target mutations. Applying the first target's bindings to the second
fails. No original linker placement is inferred.

The new vacant path returns a map and index for compact rows. For tree
inserts, compact consumes the occupied entry and borrows the tree edge
by mutable reference. Only a compact result reaches row_mut. This moves
the 32-byte output into temporary space available on the tree path.
These source choices are layout hypotheses. The object and target checks
do not rely on compiler lifetime metadata.

The census used the commands above with `--write` in place of `--qualified`
for initial creation of bodies.bin and census.json. Only the qualified
object supplies the registered bytes. Registration used
`python3 "$p/register.py" --write` then `make catalogue`.

### Earlier build retained as a negative control

In offline.log each comparison has 974/1087 raw bytes equal and 973/983 equal
outside 26 object RELAs of width four, addend -4, kinds PC32, PLT32
and GOTPCREL. All ten differences are at +0x2c6 through +0x306 in the
tree insertion path. The target passes input at rsp+8 and output at
rsp+0x30. Rust passes input at rsp+0x30 and output at rsp+0x10. No stack
operand is masked. The LSDA matches over the compiled section length.
CIE instructions agree apart from the personality reference. FDE range,
augmentation length and CFI agree excluding linkage, LSDA pointer and
trailing zero padding. The strict comparator accepts the identical
object control and rejects truncation, extension and all 1,087 individual
low-bit flips, including flips in relocation fields.

Four destinations distinguish the two bodies. The following sizes are
target then compiled. A match in this table concerns the body outside
its own relocation operands. Full helper binding remains open.

| call | 0x2dc7250 | 0x2dc7690 | target and object bytes |
|---|---|---|---|
| +0xaf | 0x2373c50 | 0x235f3a0 | 581 / 581 match |
| +0x156 | 0x23ad0f0 | 0x23a1720 | 398 / 422 mismatch |
| +0x1a8 | 0x24b99c0 | 0x24bea20 | 290 / 275 mismatch |
| +0x2f0 | 0x26da950 | 0x26db7e0 | 413 / 413 match |

The shared ring search at 0x24c68e0 matches all 308 bytes raw.
The calls to 0x2474750 and 0x24fc7a0 have matching bodies outside
three fields each. Neither unequal helper was truncated. A single
source layout explaining both inserts cannot establish both sets of
link bindings. Transitive calls, data placement, vtables, personality,
whole-ELF identity and behavior remain open. Next identify the two promotion
helpers and their differing bindings before attributing the second insert.
