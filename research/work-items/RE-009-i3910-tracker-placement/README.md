# RE-009 · #3910 · Link the five storage row tracker entries

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis of existing Storage windows. Source revision
`92db34787d`, replayed at `6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0`.
Addresses are linked ELF virtual addresses. All field offsets are decimal.

## Evidence

Change type is non-UI. The [first comparison](../RE-009-i3910-table-entry-count/)
left 217 compiler fields masked. Fifteen referenced a startup cell modeled
by the process ID. The revised Rust input uses the repository's
[cached argument string](../../../src/node115-base/src/build_mode.rs).
Its accessor and both Once callbacks match their FDEs outside compiler
fields. The accessor independently specifies the cell, callback table and
source location used by all five scans.

| Tracker | Caller and owner | Raw equal | Outside fields | Fields | Placed equal | Offset in placed.bin |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x3704210` | `0x3d49419` LtHash storage slot | 1,461 | 1,455 | 45 | 1,635/1,635 | 0 |
| `0x3704880` | `0x3d48c8e` LtHash bytecode | 1,348 | 1,343 | 45 | 1,523/1,523 | 1,635 |
| `0x3704e80` | `0x3d49c0d` LtHash account | 1,369 | 1,363 | 45 | 1,543/1,543 | 3,158 |
| `0x51eb7f0` | `0x57c52b0` archive transaction hash | 1,279 | 1,274 | 41 | 1,438/1,438 | 4,701 |
| `0x51ebd90` | `0x57c4b9b` archive block hash | 1,279 | 1,274 | 41 | 1,438/1,438 | 6,139 |

Total raw agreement is 6,736/7,577. All 6,709 non-relocation bytes
agree. Both builds give **7,577/7,577** after placement, zero residual
fields. [placed.bin](placed.bin) concatenates the placed Rust machine code.
[records.json](records.json) retains the unplaced bytes, compiler RELAs,
resolved destinations, observations and differences. Source and target
hashes in each row apply to the placed and original code respectively.

The bindings of the two archive copies agree, but the upstream calls
distinguish the owners. The replay checks `0x5b57973 → 0x57c5120 →
0x51eb7f0` and `0x5b57909 → 0x57c49f0 → 0x51ebd90` plus each store's
distinct encoder and journal. It checks equivalent chains through
`0x3c287d0`, `0x3c28a90` and `0x3c28d80` for the three LtHash stores.
See the [archive routes](../RE-009-node115-i3910-b/) and
[LtHash stores](../RE-009-i3923-abci-lthash-stores/). Fresh archive routes
skip tracking. The call sites establish conditional use.

## Placement

[place.py](place.py) selects a Rust `Entry::or_insert_with` by compiler
symbol, build mode and complete FDE size. The hub uses one 32-byte-key
specialization twice. All five code ranges are excluded from witness
and candidate searches. For a four-byte field at offset `k`, the signed
displacement is `symbol_va + addend - start - k`. The verifier compares
the final body only after every field has been assigned.

* The disjoint 107-byte accessor `0x1560a40` loads the argument pointer
  and length at +8/+16. Its compiler symbol for `ARGUMENTS` names the
  same 32-byte data object as each tracker. The unique relocation to
  initializer `0x1568de0` gives `0x64f01c0`. Addends −4 and +20 select
  the base and the Once state at +24. The two callback symbols match
  the 78-byte functions at `0x1568980` and `0x155fd80`. Their code is
  interchangeable outside fields. Slot order comes from the Rust vtable.
* The path remap in [build.sh](build.sh) produces the 64-byte RocksDB
  filename and the exact panic Location at line 109, column 51. Sibling
  iterators `0x3d4a1f0` and `0x51eb190` distinguish the two copies.
  Sibling insertions `0x3705490` and `0x51ec330` select the alloc
  BTree node Locations. Both assertions share the unique 32-byte text
  at `0x4585c0`. The eight data objects cover 224 bytes. The verifier
  checks each of eight RELATIVE pointers separately and derives the
  three unique path pointers from 231 bytes of compiler strings.
* For the clocks, runtime, native library and allocator bindings the
  checker verifies separate source excerpts, full callee extents and
  recorded masks. GOT entries come from unique dynamic relocations.
  Eight RocksDB slots and the `bcmp` import agree with the disjoint
  iterator. The unwind PLT stub resolves to `_Unwind_Resume`.
* The same build supplies 14 helper matches outside their own fields,
  including all prefix and recursive insertion specializations. The
  32-byte-key recursive insertions are distinguished by a second BTree
  Location two records beyond the one used by the tracker. For the EVM
  raw iterator drop and hub full-key builder, the nearest matching FDE
  is a layout inference. Their child edges and the final call bytes
  test that choice. The slot delete at `0x3d4c6a0` independently binds
  the two-part concat and the vector-pair destructor.

The two LSDA runs begin immediately after disjoint frames `0x3704070`
and `0x51eb190`. The checker advances by the Rust section lengths and
checks the following frames at `0x3705490` and `0x51ec330`. It obtains
FDE locations from `.eh_frame_hdr` and checks each rebased frame including
CFI, landing sites, filters and terminal padding. The common 32-byte CIE,
five 84-byte FDEs and 440 LSDA bytes total **892 distinct bytes**.

## Reproduce and limits

Run from the repository root on Linux x86-64 with rustc and Cargo 1.95.0,
GNU ar, libclang, locked offline dependencies, Python 3.12, Capstone
5.0.7 and pyelftools 0.33. Use fresh names directly below `work/` for the
relative RocksDB header path.

```sh
p=research/work-items/RE-009-i3910-tracker-placement
sha256sum artifacts/node/115/hl-node
nice -n 19 bash "$p/build.sh" serial-a
nice -n 19 bash "$p/build.sh" serial-b
nice -n 15 python3 -B "$p/place.py" work/serial-a work/serial-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script uses the original count and table definitions and substitutes
the real argument accessor for the startup stub in scratch. The two
independent builds use the bindings-only RocksDB crate and its original
lock. They produce static library objects. No captured code or linked
probe ran. The [offline log](offline.log) contains compiler versions,
build excerpts, archive hashes and verification in both build orders.
The recording option `--write` updates the two outputs only after both
builds agree. The only normalization between build certificates is a
bijection of ThinLTO private `.llvm.<number>` suffixes. Actual symbol
resolution uses the original names. All code and data comparisons are
byte-for-byte after relocation.

Tests rejected 217 shifted fields, eight shifted data pointers, nine
wrong bindings, two exchanged but identical LSDA payload addresses
and a low-bit flip at every code, data, filename and exception-metadata
position. The reversed assignment order changes all three EVM lengths.
Raising the slow threshold to 5,001 changes one non-field byte per EVM
body at offsets 830, 750 and 769.

The initializer itself is 2,452 compiler bytes versus 2,364 in #115.
Both sides have two trim calls. Seven non-field bytes of the same-build
concat differ, so its placement uses the separately checked
[Wave 4](../RE-009-i3910-storage-relocations-wave4/) helper. Helper and
dependency bodies retain their own evidence and outstanding masks.
These results establish neither a common node link nor runtime
equivalence. No additional function extent, data credit or gate change.
