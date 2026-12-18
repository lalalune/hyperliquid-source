# RE-001 #3906 foundation — four SmallMap sequence readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 6bb61e8ad7. Static only. Can the row layout and input
adapter explain the different cleanup and error paths in four of the
[foundation duplicate-key visitors](../RE-001-node115-foundation-owner-evidence/functions.tsv)?

## Evidence

All addresses are ELF VAs. Each half-open range is one complete .text
FDE and the same length as its compiled STT_FUNC. The operand records
and raw differences are in census.json. The log includes the FDE offsets,
calls, data anchors, helper hashes and controls. bodies.bin stores only
the compiled bodies in address order.

| Context and input | Dispatch / call | Range | Raw | Outside fields | LSDA bytes |
|---|---|---|---:|---:|---:|
| PerpDex array | 0x1c28a60 / 0x1c28c43 | 0x281a080..0x281a46c | 949/1004 | 948/948 | 24 |
| Locus copied bytes | 0x1a93c90 / 0x1a94188 | 0x281aa80..0x281ae82 | 951/1026 | 950/950 | 76 |
| Mempool array | 0x1b33860 / 0x1b33a43 | 0x281c6f0..0x281ca0e | 727/798 | 726/726 | 68 |
| SpotClearinghouse copied bytes | 0x19f5700 / 0x19f5bf8 | 0x281df00..0x281e302 | 952/1026 | 950/950 | 76 |

### Array readers

0x19fd1b0 calls the PerpDex dispatch at 0x19fd611 and 0x19ff019.
The field list referenced at 0x19fdf9c ends in `perp_to_annotation`,
also loaded separately at 0x19ff453. At 0x281a099 the count is capped
at 0x2222, floor(1 MiB / 120), for initial allocation. At +0x112
the visitor calls 0x1c43510, whose tuple expectation is checked at
0x1c43c4c and 0x1c4410c. On error after initialized rows the loop
adds 8 at +0x344, calls 0x230ac20 and advances 120 bytes. The unwind
path at +0x3c4 calls 0x2783680 instead. The two 189-byte helpers read
the first capacity at +0 and +8 respectively. Both match their own
compiled symbols outside fields. This supports value versus pair drop.

0x1bd6460 calls the Mempool dispatch at 0x1bd6c05 and 0x1bd6e5d.
0x1bd72f4 and 0x1bd7d68 load `address_to_txs`. At 0x281c710 the
visitor reads a 32-bit count and caps initial allocation at 0x5555,
floor(1 MiB / 48). The zero-count branch starts an empty vector.
Each iteration stores the remaining count at 0x281c7ae before calling
0x1971d50. This tuple reader calls 0x1b772a0 and 0x19ad2c0, the same
key and value readers as the map form in
[the Mempool probe](../RE-001-node115-mempool-map-27cb670).
The cleanup at 0x281c936 steps 48 bytes per row. The helpers 0x2303430
and 0x277a460 step 352 bytes per vector element and call 0x23001a0.

### Copied bytes

The prior [Locus](../RE-001-node115-locus-sets-27d7d30) and
[SpotClearinghouse](../RE-001-node115-spot-pmr-27dc7f0) checks trace
these dispatchers from 0x1ac8460 and 0x197a6c0. sequence.py replays
their field and tree anchors. Each dispatcher supplies begin, end and
zero count. The visitor caps allocation at 0x5555 rows. Empty input
reaches the builder. Otherwise it checks count overflow, widens the
byte at +0x103 and calls the scalar reader at +0x10b. Both 125-byte
readers use the invalid-type template at 0x44f07a. Slot +24 of vtables
0x6433fd0 and 0x6435650 resolves to 0x26a13d0, which supplies
`a tuple of size 2`. Both write tag 1 after the formatting call.
On normal return the test at +0x110 therefore takes the error path
and the visitor sets its own tag to 1 at +0x26c. Nonempty copied
bytes fail on the first scalar. Other representations and exceptional
exits are outside this inference.

These two builds have identical unrelocated visitor text but distinct
Rust types, object files, caller chains and target destinations. Seven
fields differ, including two calls to the same drop function per type.

| Role | Locus | SpotClearinghouse |
|---|---|---|
| Scalar | 0x264a650 | 0x2648520 |
| Growth slot | 0x64e65b0 | 0x64e6898 |
| Builder | 0x2da1e80 | 0x2da7f10 |
| Set iteration | 0x2443a40 | 0x2444c50 |
| Set cleanup | 0x2474630 | 0x2476150 |
| Vector cleanup | 0x277a840 | 0x27780e0 |

## Implementation and comparison

The three linked MIT probes use the wave5 SmallMap and the RE-008 state
and EVM models. annotation.rs independently instantiates the Perp and
Annotation map and a row vector against the same locked libraries as
the spot probe. The concrete types are layout inferences. All four
use rustc 1.95.0, ThinLTO, optimization level 3 and overflow checks.

| Annotation probe | Three codegen units | Five codegen units |
|---|---:|---:|
| Map alone | 1079 bytes | 1004, four non-field differences |
| Map and row vector | 1004, qualifies | 983 bytes |

The map-only five-unit object uses tuple drop at +0x353. Its padding
at +0x344 replaces the pointer adjustment. Substituting tuple drop
for value drop in the qualifying build passes masking and fails
destination validation. The Mempool control substitutes byte reader
0x264b590. Each set reader separately rejects all seven substitutions
from its counterpart. The combined comparison rejects all 3854
individual low-bit flips, one-byte shifts, truncations and extensions.

Four relocation-qualified windows, three unique compiled text hashes,
zero raw-identical bodies and zero unmatched selected visitors.
3579/3854 bytes agree raw and 3574/3574 agree outside 70 ELF RELA
fields, four bytes each, PC32, PLT32 or GOTPCREL with addend -4.
Each target displacement, GOT pointee where applicable, duplicate-key
literal, count overflow Location where used and unwind PLT binding
is checked. CFI streams agree allowing trailing source NOPs, and
244 LSDA bytes match. No helper or twin registration is inferred.

The tuple helpers at 0x1c43510 and 0x1971d50 match 3092/3242 and
2975/3116 bytes raw and all non-field bytes. Helper comparisons use
called symbols and operand checks, without recursive closure. Builder
lengths compiled/target remain 3411/428, 758/742, 874/543 and 902/742
in table order. The annotation and Mempool growth symbols were not
resolved in their scanned objects. Whole data, vtable, helper, CIE,
personality and final link identity remain open. No gate change.
Next isolate the 16-byte difference at 0x2da1e80.

## Reproduce

From repository root on Linux x86-64 with cached locked dependencies
and a fresh output directory. Both passes build separate objects and
compare the object hashes and the complete saved census. No probe or
captured executable is run.

```sh
p=research/work-items/RE-001-foundation-map-seq-281aa80
bash "$p/check.sh" work/map-seq >work/map-seq.log
cmp "$p/offline.log" work/map-seq.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x281a080 --stop-address=0x281a46c artifacts/node/115/hl-node
```

Append --replay to check.sh to reuse the built objects. To regenerate
the evidence after building, run `python3 -B "$p/sequence.py" work/map-seq 1 --write`.
Registration uses `python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`.
