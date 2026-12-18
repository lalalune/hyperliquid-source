# RE-005 #3929 · Why do the two vector unwind tables differ by five bytes?

Serialization. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference c0dcf4100d via 09fd9d0eed, [QC and proof sort chains](../RE-005-node115-serialization-qc-sort-chain/).
This is a compile-only experiment on the two residual frame differences.

## Observation

Both +26 call fields in the maps at ELF VAs 0x4de6470 and 0x4de6040
lead to 687-byte vectors. The exclusive FDE ranges are
0x5825e60..0x582610f and 0x5826110..0x58263bf. Both have the same
compiler text hash and distinct linked bytes. The +35 fields reach
0x5821250..0x5821335. Its +172 field calls 0x58225c0..0x58226fc.
The scalar's +196 and +220 fields and the slow reader's +283 and +307 fields
call 0x5822700..0x582270e. Names for these private functions are
inferred from the matched reader and its error paths.

The target LSDA begins ff ff 01 11. The call-site table uses ULEB128.
All three entries have action zero. Offsets are relative to either vector.

| Covered bytes, end excluded | Landing pad | Operation |
| --- | --- | --- |
| 364..473 | 645 | Row callback at +375 and growth at +467 |
| 614..627 | 643 | Checked refund panic at +621, then jump to +645 |
| 627..687 | 0 | Tail including cleanup and unwind resume |

The ordinary compiler emits ff ff 01 16 with one additional leading
entry 00 ec 02 00 00. This covers [0,364) with no landing pad and
action zero, including the call at +34. The remaining 17 bytes agree.
The two builds also agree on CFA instructions after the established
object-end padding rule. At +617 the refund Location still points
to 0x64b0ff0 in the target, decoder.rs line 93 column 13. The compiler
emits a different path and coordinates as recorded in offline.log.

## Comparison and controls

[unwind.py](unwind.py) moves the generic vector implementation into
the decoder module in both comparison builds. Row becomes a type
parameter. We vary only the two helper annotations within that layout.
Mask bit 0 asserts rustc_nounwind on invalid_varint_discriminant and
bit 1 asserts it on varint_decode_u64_slow. Mask 0 uses stable Rust.
Masks 1 through 3 use the internal rustc_attrs feature with
RUSTC_BOOTSTRAP=bincode_fork for the fork rlib alone. The compiler
warns about this feature. Never run these experimental decoders.
The annotation imposes a compiler assumption which may be invalid for
other reader implementations.

The verifier walks each object graph from its root, checks compiler
and node body hashes against the previous packet and rechecks the
relocation sites, dynamic slot destinations, FDE header, range, CIE,
CFA program and LSDA. The unresolved limb symbol can change its
numeric .llvm suffix. PC-relative data references use the prior field
destinations. The verifier inspects the new vector refund Location
separately. Other pointed-to data are outside the new claim.

Each vector has 659/687 raw bytes and 651/651 outside nine four-byte
RELA fields. The 25 and 28 body sets overlap at 13 VAs. Their union
retains 32,959/34,054 raw and 32,874/32,874 outside 295 fields
across 40 disjoint FDEs and 26 compiler body hashes. See the prior
packet's bodies.bin and proof.bin for the raw object bytes.
[records.json](records.json) retains the comparison record hashes,
frame totals and raw fields on the two paths for every mask.

An additional stable Rust control moves the function pointer retention
for the cold helpers from the fork to the QC caller. The map, vector
and invalid-marker bodies and frames agree, including the vector LSDA.
The scalar shrinks from 229 to 226 bytes as three six-byte indirect
calls become five-byte direct calls. The slow reader changes scheduling
and switches both calls to direct, producing 313 bytes against 316.
These are failed body comparisons. The local rows in offline.log
give VA, size and compiler field offsets.

## Reproduce

Repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e) and cached dependencies for the same frozen
offline tikv-jemallocator 0.6.0 four-job build as the reference.
Edition 2021, opt-level 3, checked overflow, v0 names and ThinLTO.
Keep the original support codegen units, four for QC and three plus
six for proofs. Initial capture used --write. Each replay compiles
the entire matrix twice and requires identical records. Only static
ELF analysis and local compilation are involved.

~~~sh
p=research/work-items/RE-005-node115-serialization-vector-unwind
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/unwind.py" >work/vector-unwind.log
cmp "$p/offline.log" work/vector-unwind.log
objdump -d --start-address=0x5825e60 --stop-address=0x58263bf artifacts/node/115/hl-node
~~~

## Results and limitations

Masks 0, 1 and 2 each fail precisely these two vector LSDA checks.
Mask 3 passes for all 40 frames across the two builds. A one-bit
change in either vector's LSDA or CFA program must fail. The
[log](offline.log) gives root, vector, mask, body and matching frame
counts, CFA and LSDA byte totals for passing frames, vector LSDA
and refund Location.

This isolates a sufficient compiler assumption. The original source
annotations, cross-crate optimization and unwind guarantees remain
unknown. The ordinary builds still match 38 frames. The refund
Location, 0x5821540 limb body in these builds, external callees,
complete data and final placement remain open. No new windows or
gate changes. Can the same unwind result be obtained through ordinary
inference with the helpers visible to the optimizer while preserving indirect calls?
