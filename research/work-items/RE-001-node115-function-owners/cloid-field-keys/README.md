# RE-001 #11362 · Shared Cloid field adapter

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision 440ee96ffbb1aede7507657cac83669ffecafd4c.
Scope is this folder only. Static ELF VAs, half-open FDE ranges.

## Evidence

The historical table leaves **0x260e230..0x260e38a** unknown because
caller owners disagree. Propose one dependency owner, rmp-serde
SerializeStruct::serialize_field for optional Cloid. Orderbook and API
are use sites. The precise generic symbol is inferred. The two registered
354-byte instances 0x44f7ef0 and 0x520bee0 retain their dependency ownership.

* OrderCore 0x25dd010 guards the field, passes +0xa1 in R8, key 63 at
  0x5f15ce and length 1. The other parent 0x25ddab0 passes +0x94,
  636c6f6964 at 0x5f15fd and length 5. See the two decoded calls and
  the corresponding OrderCore offsets at 0x449b01e and 0x519601e.
  The latter adapters hardwire c and receive the field in RDX. A fifth
  site at 0x517880a supplies a stack field. No exclusive caller claim.
* The 346-byte adapter saves R8 and conditionally writes the dynamic
  key when serializer byte +11 is nonzero. Tag 1 advances by one to
  the 16-byte value. All three adapters supply a 34-byte buffer,
  length 16 and zero R8D at the indirect call. The same .rela.dyn
  R_X86_64_RELATIVE slot 0x64e4d08 resolves to registered impl-serde
  to_hex_raw 0x2eabb50. The returned slice goes to write_str.
  The alternative appends MessagePack nil (c0) with capacity handling.
  In the dynamic adapter a failed key write bypasses the tag read,
  while successful value paths add four to the high-bit sentinel.
* Compare the OrderCore schema in RE-004-i3908-p02g-order-core-pretty/
  harness/l/src/book.rs and sibling order-core-rmp. The explicit long
  key plus shared formatter distinguishes this optional value from
  arbitrary order IDs. edges.log records all three bodies, FDE hashes,
  five caller slices, raw relocation and helper references. Manual
  dataflow interpretation supplements the structural assertions.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, x86-64 detail mode.
The pinned .text VA bias is 4096, .rodata and .rela.dyn use file offsets
equal to VA. Static reads only.

```sh
d=research/work-items/RE-001-node115-function-owners/cloid-field-keys
python3 "$d/replay.py" > work/cloid-edges.log
cmp "$d/edges.log" work/cloid-edges.log
```

Three shifted formatter addends rejected and both dynamic key spans
distinguished from length +1. No source build, byte masks, new compiler
window, exhaustive indirect references, complete helper identity or gate
claim. Next resolve the second parent's 16-field schema and TIF adapter.
