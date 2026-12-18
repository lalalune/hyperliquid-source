# RE-001 #3929 · JSON result cleanup for hybrid maps

Foundation allocation, rust-core dependency. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bc3e54805f. Static only. Which drop paths distinguish four
S3 residuals with empty attribution?

## Evidence

Addresses are ELF VAs with exclusive ends. The .eh_frame FDEs
agree with the S3 ledger. The comparator checks direct .text call
and jump candidates by disassembling from the caller FDE start.

| Range | Caller | Call sites | Map offset | Row bytes | Tree helper |
| --- | --- | --- | ---: | ---: | --- |
| 0x1d93090..0x1d93186 | 0x1f79e50 | 0x1f7ad79, 0x1f7ad8b, 0x1f7ad9d, 0x1f7adaf | 0 | 184 | 0x2446d20 |
| 0x1d947f0..0x1d948e6 | 0x1f955b0 | 0x1f962dd, 0x1f962ef, 0x1f96301, 0x1f96313 | 0 | 40 | 0x2444fa0 |
| 0x1d9bf00..0x1d9bff6 | 0x1de0560 | 0x1de09ed, 0x1de09ff | 24 | 40 | 0x2444fa0 |
| 0x1da98f0..0x1da99d6 | 0x1dcb940 | 0x1dcbd6f, 0x1dcbd7e | 24 | 112 | 0x244ea80 |

The first word at the map offset is tested by negation. Signed
overflow selects the tree. If its root pointer is null the iterator
starts empty. Otherwise the code initializes both ends and loops
on dying_next until the returned pointer is null. The next niche
0x8000000000000001 selects an error pointer at +8 for the first
two functions and +0 for the last two. They call 0x1daeb80 and release
40 bytes, including on unwind. A zero deque capacity skips release.
For a nonzero capacity the first variant multiplies by 0xb8. The
middle two shift by three and multiply by five via LEA. The
last multiplies by 0x70.

The [state decoders](../RE-008-alt-state-type-decoders/README.md)
register 0x1de0560 as a StrRead sequence reader for a (User, book
record) tuple. This supports the prefixed layout in the third row.
The [tuple readers](../RE-001-node115-alt-serde-json-seq-tuples-w2/README.md)
also register 0x1dcb940 as a serde_json SeqAccess method.
The 20-byte user and padding, key and value types and the two
other callers' field names remain inferred. Drop glue alone cannot
recover the non-owning data.

## Implementation and comparison

[carrier.rs](carrier.rs) uses the repository's MIT L1Map and Rust
1.95.0 core::ptr::drop_in_place for Result. It models an owned message,
an I/O error and trivial cases in a boxed record with two coordinates.
It retains the error-code destructor and the map iterator methods.
Using serde_json::Error directly in an earlier trial left a call
to its outer destructor and produced 187 bytes. The model is limited
to layout and cleanup.

Four distinct complete FDEs match four complete STT_FUNC sections
outside relocations. Zero raw matches, four qualified. The first three each
agree on 228/246 bytes raw and all 226 bytes outside five four-byte
RELA fields. The last agrees on 213/230 raw and 210/210 outside
five fields, totaling 897/968 raw and 888/888 outside 20 fields.
Each of the first three masks has one match across equal-sized FDEs.
The fourth also matches 0x1daa540, which has a nonempty S3 allocation
and receives no credit here. [bodies.bin](bodies.bin)
stores unplaced objects in table order followed by the error helper.
[census.json](census.json) records body hashes, raw differences,
PC-relative operands and destinations, calls and unwind data.
PLT32 fields at +41, +199 and +242 (+41, +183 and +226 in the last row) bind the error drop, tree step and
_Unwind_Resume. GOTPCREL at +144 (or +145) and +234 (+141 and +218 in the last row) binds sdallocx
via 0x64df4a0 to 0x635de30. All addends are -4. The PLT stub resolves
to the named unwind import. CFI programs agree modulo trailing
DW_CFA_nop padding and each 16-byte LSDA agrees exactly.

The supporting error drop matches 222/242 bytes raw and 222/222
outside its five fields, including a check of the allocation and
unwind targets. Local dying_next functions are 942 bytes for the first
three rows and 922 for the last, all against 938. Separately, the replay compares all four helper
destinations verbatim to the prior linked outputs for
[ErrorCode](../RE-002-node115-wave20-alloc-panic-link/README.md)
and [dying_next](../RE-002-node115-wave20-mono-link/README.md).
These helpers receive no new credit. The local tree mismatch,
I/O error vtable contents, allocator body, indirect users, CIE
and personality binding, whole ELF and dependency denominator
remain open. No gate change.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0. The locked upper-struct-drop-glue harness supplies
tikv-jemallocator 0.6.0 offline. See [census.py](census.py) for the
Cargo and rustc commands. ThinLTO, checked overflow, two codegen
units and LLVM inline-cold-callsite-threshold=90 are probe settings.
The default cold threshold left a 206-byte error helper.
The first three use the default carrier source. The last uses
--cfg wide to retain 112-byte rows alongside the 40-byte rows.
The same error destructor bytes are emitted by both configurations. The linker
is a no-op. Neither probe nor captured program runs.

```sh
p=research/work-items/RE-001-node115-json-map-result-drops
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Two builds agree. The one-unit control produces four equal-length
bodies but only 75, 73, 75 and 60 raw-equal bytes. All fail qualification.
Truncation, opcode flips and every redirected root operand are
rejected. [offline.log](offline.log) records the results. Use --record
to regenerate evidence, then --register and make catalogue. Next
test which tree iterator users preserve the node's empty-root branch
ordering in the three 938-byte helpers.
