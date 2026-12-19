# RE-009 #3923 · What does the ABCI root visitor at 0x3716040 pass to each child?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6b159483d3. Static ELF virtual addresses. Change type is non-UI.
This resolves the [vtable census](../RE-009-node115-abci-vtable-census/targets.tsv)
entry for a 2048-byte receiver reachable from the ABCI root.

## Observations

The parent descriptor 0x646ecb0 gives layout 2064/8. Its visit method
[0x3714d60,0x3714dec) passes two fields at receiver +2048 and +2056
with descriptor 0x64652c8. The third field uses the unadjusted receiver
and descriptor 0x6469120 at 0x3714d95. All three slices have one entry
and go to 0x41adc70. Thus the parent supplies the byte array last.

Indexed FDE 0xe06e38 covers [0x3716040,0x3716277). The only RELATIVE
entry naming this start is 0x6469138, at +24 of descriptor 0x6469120.
Its layout is 2048/1 with no drop and its second method 0x3715ff0
allocates 48 bytes and writes two absent 24-byte slots. In the visitor:

- At 0x371607c the first 16384 bytes of scratch storage are cleared.
  The loop at 0x37160e0 writes 16 consecutive pointers per iteration.
  The SIMD constants are [0,1] and paired even offsets 2 through 16.
  The exit at 0x3716172 compares the element count with 2048.
- At 0x3716190 the next loop interleaves pointers with descriptor
  0x647ad28. The code copies 32768 bytes at 0x3716208. At 0x371620e
  it materializes an eight-byte 2048 and pairs its address with
  descriptor 0x6488138. The slice lengths stored at 0x3716235 and
  0x371624e are 2048 and 1, in that order.
- The call at 0x3716265 reaches [0x41ae280,0x41ae3db), FDE 0x1293af8.
  For an absent child the helper calls the constructor at slot +32,
  drops the old slot via 0x41c70d0 and installs its replacement. Visits
  through +24 use the same child until the slice ends or a status fails.
  Child zero uses 0x1419620 and 0x14193f0, child one 0x14199b0 and
  0x14196d0. The helper, parent constructor and leaf writers have prior
  comparisons. Only the new visitor is registered here.

## Inference and limits

[fixed.rs](fixed.rs) models a fixed byte array visited in index order
followed by its u64 length. It reuses the MIT [group implementation](../RE-002-node115-elf-root-groups/groups.rs).
Leaf methods are opaque in the object build. The descriptors establish
method slots, layout and destinations, without identifying the source
field name, the signedness of all receiver types, or the original Rust
type. No digest algorithm, enclosing state, leaf implementation, allocator,
dynamic loader, helper personality at 0x5cad7b0 or whole ELF is claimed.
Next identify the two trailing words of the 2064-byte parent. No gate change.

## Static comparison and controls

Two independent object builds give identical bodies and records.
[bodies.bin](bodies.bin) holds the unplaced visitor then the helper.
[census.json](census.json) records the SHA-256 values, raw differences,
RELA fields, resolved edges, descriptor methods and unwind data.
For the visitor 512/567 bytes agree raw, 511/511 outside 14 four-byte
fields and 567/567 after placement. Only one of 35 equal-size FDEs
qualifies. The helper gives 337/347 raw, 335/335 outside three fields,
347/347 placed and one match in 86. Only PC32, PLT32 and GOTPCREL with
addend -4 are excluded. Each operand, the nine constant pairs, both
object vtables and the two GLOB_DAT import names are checked. CIE,
CFA program and LSDA agree, including absence for the visitor where
applicable. Only the helper's personality differs in representation.

A one-unit library build gave a 552-byte visitor with different stack
reuse. The retained ThinLTO probe keeps the one- and two-child group
specializations. Widths 2047 and 2049 produce 599 and 559 bytes.
An opcode flip and a shortened extent fail. Flipping each relocation's
low byte passes the mask but fails destination binding. The local Rust
tests exercise slot counts 0–3, element order, reuse, early failure at
the first or last byte and length failure. No captured code is run.

## Reproduce

From the checkout root with Python, Capstone, GNU binutils, rustc 1.95.0
and the authenticated ELF, run

```sh
d=research/work-items/RE-009-node115-abci-root-array2048
mkdir -p work
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3714d60 --stop-address=0x3714dec artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3715ff0 --stop-address=0x3716277 artifacts/node/115/hl-node
bash "$d/run.sh" >work/array2048.log
diff -u "$d/offline.log" work/array2048.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) includes compiler flags and versions.
Only test duration is removed. Replay permits consistent changes in
compiler-generated symbol hashes. No Cargo dependencies. Initial
generation used run.sh --write, then bash "$d/register.sh" and make catalogue.
