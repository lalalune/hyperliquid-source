# RE-005 #3929 · Shared byte-vector element decoder

Serialization, Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 75b4a3dfe6. Static analysis and independent object builds only.
No gate change.

## Evidence

Can the second caller of the [bulk byte reader](../RE-008-node115-consensus-blob-reader/)
be reproduced with both its child bodies in the same compilation?
The enclosing function starts at 0x5b56660. At 0x5b56853 it loads
0x4e05f10 into RDX. Two moves set RDI and RSI, then 0x5b56865 calls
0x5824c60. Inside that [vector reader](../RE-008-i3926-consensus-bincode-vec-decoders-115/)
0x5824c6e saves RDX in R14 and 0x5824d6a calls R14. The verifier
checks for intervening writes to the saved register in this interval.
The callback occupies the full FDE 0x4e05f10..0x4e05fd7.

* At 0x4e05f1f it loads 0x5b56950 into RDX. At 0x4e05f29 it calls
  0x5824b60. The byte specialization uses a bulk copy. Its length
  decoder at 0x5824b79 calls 0x5821250. It checks the charge and
  input length before allocating. The callback argument is unused
  inside the specialized reader.
* Tag 18 selects success at 0x4e05f32. The function allocates 40 bytes
  through slot 0x64df480 at 0x4e05f4c, writes two counts of one and
  transfers three vector words. A null allocation reaches the error
  handler through 0x64df490 with alignment 8 and size 40. The landing
  pad at 0x4e05fb9 releases nonzero vector capacity through 0x64df4a0
  before resuming unwinding. Failed reads skip this allocation.
* The instructions are consistent with a newtype around Arc of Vec
  of u8. The allocation and fields alone do not establish original
  source names or the precise owner type.

## Implementation and comparison

[shared.rs](shared.rs) adds a conversion and a wrapper to the pinned
[RE-008 byte and blob source](../RE-008-node115-consensus-attachment-reader/attach.rs).
Direct construction with Arc::new in a single function gave 203 bytes
in an exploratory four-CGU build. Using a separate conversion through
Into and then wrapping the result shares the final store between the
error and success paths. The matching build uses two codegen units.
At three, the bulk reader still has 249 bytes but 105 differences
outside its relocation fields.

| Complete FDE | Raw equal | Equal outside RELAs | Use |
| --- | ---: | ---: | --- |
| 0x4e05f10..0x4e05fd7 | 177/199 | 175/175 | selected callback |
| 0x5824b60..0x5824c59 | 236/249 | 233/233 | existing reader |
| 0x5b56950..0x5b569a9 | 89/89 | 89/89 | existing byte callback |

Only the first row is proposed for registration. Both the first and
second have unique matches among same-length FDEs. Four copies of the
byte callback agree raw. The RDX reference selects one, with no extra
credit. [Records](records.json) retain all differing offsets, source
symbols and unlinked [section bytes](bodies.bin) by offset. The masks
exclude only four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
The verifier checks all ten fields including six in the selected body,
the unlinked opcodes, resolved displacements, relative slots, memcpy
import, resume PLT and compiled child symbols. No vtable reference
appears in the three bodies. The CIE and CFA checks pass for all three
under the existing padding and personality rules. The selected body's
20-byte LSDA agrees. Controls reject mutations to all ten operands,
six boundary bytes and six unwind records. Two builds agree.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7. The
[replay](rebuild.py) builds tikv-jemallocator 0.6.0 offline from the
[existing lock](../RE-002-node115-collections-monomorph-census/harness/Cargo.lock)
and reuses the earlier fork scalar probe. The host crate uses edition
2021, opt-level 3, checked overflow, v0 symbols, PIE, ThinLTO,
two CGUs, SLP disabled and MIR opt level 1 with RUSTC_BOOTSTRAP scoped
to node. These are comparison conditions. No linked target or generated
probe is run. [Offline output](offline.log).

~~~sh
p=research/work-items/RE-005-node115-serialization-shared-blob
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -Vv
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest -v tests.test_serialization_shared_blob_115
objdump -d -Mintel --start-address=0x4e05f10 --stop-address=0x4e05fd7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b56660 --stop-address=0x5b5694c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5824b60 --stop-address=0x5824c59 artifacts/node/115/hl-node
~~~

## Limitations

This local u64 decoder has 191 bytes against 229 at 0x5821250.
Its unmodified bytes and RELAs remain in records.json as a negative.
The [separately placed scalar](../RE-005-node115-bincode-fork-cross-cgu-reloc-placements/)
at file offset 1554 in linked-code.bin is rechecked at 229/229 raw.
The enclosing vector consumer, allocator and runtime implementations,
exact compiler partition, original dependencies and whole-image
placement are open. Next follow the parent at 0x5b56660 and its 400-byte output.
