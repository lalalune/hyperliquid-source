# RE-001 #3906 · Composite keys in L1Map row construction

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree e3a5aed7f5. Question: can the same unordered-row constructor
explain six complete functions with different key equality paths? All six
are relocation-qualified. None is raw-equal. No gate change.

## Evidence

ELF virtual addresses, half-open .text FDEs. The file offset of each start
is VA minus 0x1000, verified through the ELF load mapping by the replay.
Each row has three incoming direct calls. The table gives one call site per
row. [census.json](census.json) gives the 18 caller FDE starts and call sites,
target and object hashes, instruction operands, CIE/FDE bytes and exception
tables. [offline.log](offline.log) includes the E8 encodings.

| Range | Caller site | Row bytes | Modeled key | Raw equal | Outside fields | LSDA bytes |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| 0x4dac4b0..0x4dac677 | 0x597ac3c | 48 | Choice | 427/455 | 423/423 | 32 |
| 0x4dae800..0x4dae9ab | 0x597e2ae | 24 | Ranked | 402/427 | 399/399 | 28 |
| 0x4dae9b0..0x4daeb6b | 0x59830dd | 56 | Choice | 414/443 | 411/411 | 32 |
| 0x4dafb10..0x4dafd06 | 0x598f584 | 104 | Composite | 473/502 | 470/470 | 32 |
| 0x4dafd10..0x4dafecc | 0x596a61d | 64 | Wide | 419/444 | 416/416 | 28 |
| 0x4db0de0..0x4db0fb2 | 0x59915d3 | 48 | Account | 441/466 | 438/438 | 28 |

The two Choice loops compare a tag at +0. For tag 1, the comparison
at 0x4dac590 checks the word at +8 before returning to the common byte
comparison at +1. The other path compares only the byte after tag equality.
The strides are 0x30 and 0x38. Ranked checks the dword at +8 before the
word at +0. Account checks 20 bytes at +8 before the word at +0. Wide
uses two 16-byte lanes for equality and advances by 0x40. At 0x4dafd88
a duplicate produces 0x8000000000000001 and frees nonempty storage.
At 0x4dafdbd the threshold is 64. On the longer path the tree call
at 0x4dafde8 precedes the 0x8000000000000000 discriminator store.
These observations fit sorting by key, rejecting equal neighbors and
shrinking a compact ring or collecting a tree. Type names and uninspected
payloads in rows.rs are layout projections.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12, Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-001-node115-l1map-composite-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

The replay builds a library and a ThinLTO cdylib twice in fresh work/
directories. Only independent Rust host tests run. The compiler arguments
and outputs appear in offline.log. No Cargo graph is assumed. The MIT
constructor in rows.rs uses the same array_windows scan and storage choice
as [alt-l1map-bulk](../RE-001-node115-alt-l1map-bulk/src/lib.rs).
The four-limb comparison follows [map-order-raw](../RE-002-node115-hashbrown-map-order-raw/map.rs).
The map, allocator reference and comparison routines are pinned below
the local files in MANIFEST.sha256.

[bodies.bin](bodies.bin) concatenates the six complete unplaced STT_FUNC
sections. Both builds must agree on code, symbols, fields, unwind records
and helper hashes. Of 2,737 bytes, 2,576 agree raw and all 2,557 outside
45 four-byte fields agree. Each field must start at zero in the object
with addend -4 and type R_X86_64_PLT32 (E8) or R_X86_64_GOTPCREL (FF15).
The signed target displacement must resolve to the recorded destination.
The replay checks relative GOT entries and the _Unwind_Resume PLT import.
The CIE personality is checked via its reference and slot. Frame ranges,
CFI instructions and all 180 LSDA bytes match. Only trailing zero CFI
alignment is allowed to vary after the referenced addresses are checked.

## Controls and gaps

The replay rejects short and long bodies and a low-bit change at each
of 2,737 target offsets, including operands. The two same-shape bodies
0x3cbf480 and 0x3cc0730 fail the corresponding destination lists. They
receive no credit. Host controls cover lengths 0, 1, 2, 20, 21, 64 and
65, nonadjacent duplicate inputs, tag-dependent equality and word order.

Following the emitted symbols gives raw-equal insertion sorts at 0x53ec110
(238 bytes, descending u32 then ascending u64) and 0x53e9410 (323 bytes,
unsigned four-limb order). The 356-byte Account sorter at 0x53ebfa0
agrees outside a memcmp GOT displacement at +0x5a, with a swapped-slot
negative control. No additional helper windows are claimed.

The initial Choice projection with two unconstrained u8 fields gives the
same parent bytes but different insertion sort lengths, 475 vs 554 and
533 vs 596. A third build with `--cfg raw_bytes` preserves this negative
control. Using a bool in the first variant and a three-state field after
the u64 in the second reproduces both parents and both full insertion sorts
(0x53ed1d0, 554/554 and 0x53ebb10, 596/596). This connects the layout
in [sort-keys-raw](../RE-002-node115-hashbrown-sort-keys-raw/keys.rs)
to these two callers. The exact number of field variants is unresolved.

At 0x4dafb10 the 104-byte row uses three u64 fields at +0, +8 and
+16, a byte at +56 and a 32-byte comparison at +24. The equality loop
at 0x4dafbe2 checks them in that order. The insertion sort at 0x53f08e0
compares the byte before the third word. This agrees with the field order
identified by [insertion-sorts](../RE-002-node115-rust-core-insertion-sorts/README.md).
The tuple comparison in rows.rs reproduces the constructor but gives
only 274/708 raw bytes of this sort. The compiler's first memcmp field
is at +0x101 and the target's at +0x102. Both second fields are at
+0x22c. The replay preserves this failure. No sort credit is requested.

The original sampler allocator uses the default GlobalAlloc resize and gave
382/376, 371/362, 336/327, 357/334 and 382/376 bytes for shrink_to in table
order excluding the later Composite probe. The compile-only driver now selects realloc or rallocx according to
alignment and the requested size, following the ABI of the vendored
tikv-jemallocator 0.6.0. The original five constructor bodies were unchanged.
The six shrink functions agree on 1,952/2,102 raw bytes, all 1,910
bytes outside 48 call fields, CFI and 120 LSDA bytes. The two 376-byte
bodies call different guard destructors. The replay checks each reference
and rejects swapped realloc and sdallocx slots. This evidence gives no
additional registry credit.

The tree and long sort helper hashes, lengths and raw counts remain
diagnostics. Allocator implementation, guard destructors, transitive calls,
data, vtables, linked placement and the component denominator remain open.
Next resolve the four-byte extent difference at 0x5168170 and inspect
the 0x516c460 tree collection outside its relocation fields.
