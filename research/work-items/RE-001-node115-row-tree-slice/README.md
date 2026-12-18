# RE-001 #3929 · Drop a slice of rows containing trees

Foundation allocation, rust-core dependency. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference fe2c24cc17. Static comparison only. All addresses are ELF VAs.

## Evidence

The empty-attribution S3 row 0x1537770..0x1537afd is a single 909-byte
.text FDE. The five direct calls found by scanning .text and decoding from
the enclosing FDE starts are at 0x148a469, 0x149c560, 0x152aca3, 0x152de0b
and 0x1537c23. At 0x148a465 the pointer difference is divided by 32.
At 0x1537c10 the caller passes the buffer and length from +8 and +16,
then multiplies capacity by 32 at 0x1537c30 for deallocation. A previous
Vec<Value> label on this caller cannot establish the element type.

The callee indexes by 32 at 0x15377c7. It skips a null root at +8, with
height and count at +16 and +24. The traversal reads parent +0xb0,
parent index +0x194 and length +0x196, descends through edges at +0x1a0,
and frees 416 or 512 bytes. Eleven 16-byte values before the parent,
eleven 20-byte keys after it and 16-byte alignment fit. The unwind
path references 0x63fd858. Its RELATIVE pointer and compiler absolute
relocation select the same Rust 1.95.0 alloc btree/navigate.rs line 600
column 48. See the earlier layout lead in
[the residual census](../RE-002-node115-sysroot-residual-census/harnesses/rsc3_strmaps_f/lib/src/lib.rs).

## Implementation and comparison

`probe.rs` retains core slice drop glue for a u64 paired with
BTreeMap<[u8; 20], u128>. Only layout and cleanup are inferred. The
unread leading word and nominal key and value types remain unknown.
The locked allocator harness supplies tikv-jemallocator. The rustc
ThinLTO thresholds of 550 are probe settings. At one codegen unit the
same-sized symbol reverses two register clears at +350 and differs at
four unmasked positions. Two units reproduce the target order.

The two positive builds agree on the entire selected compiler object.
One of one windows qualifies, zero raw-equal, 893/909 bytes raw and
893/893 outside four zero-filled RELA fields. GOTPCREL +33 and +888
select _rjem_sdallocx via 0x64df4a0 to 0x635de30. PC32 +895 selects
the Location. GOTPCREL +901 selects unwrap_failed via 0x64df830 to
0x1680c10. The FDE search finds only this masked match. CFI programs
agree after trailing zero padding and the 16 LSDA bytes agree. The
record includes both frames, the object and target hashes, calls and
field bytes. A flipped opcode and truncation fail, as does redirecting
each operand even though masking alone accepts it.

## Reproduce

Linux x86-64 with rustc and cargo 1.95.0, Python 3, pyelftools and
Capstone. Run from the repository root. The replay builds offline with
a no-op final linker. Neither probe nor captured program runs.

```sh
set -e
p=research/work-items/RE-001-node115-row-tree-slice
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/row-tree-slice.log
diff -u "$p/offline.log" work/row-tree-slice.log
objdump -d -Mintel --start-address=0x1537770 --stop-address=0x1537afd artifacts/node/115/hl-node
```

Initial capture used --generate and registration used --register then
`make catalogue`. No linked placement, CIE, independent helper rebuild,
caller identity, runtime behavior or whole-component gate is claimed.
Next trace the row producer at the sort caller to distinguish the
leading word and actual tree type.
