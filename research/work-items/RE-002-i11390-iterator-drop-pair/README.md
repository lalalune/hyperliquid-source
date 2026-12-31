# RE-002 #11390 · The owning iterator drop and the iterator it calls

Can the 379-byte drop at 0x24842d0 call a matching 938-byte
`dying_next` at 0x2441210 **in the same compiler object**? Yes.
The two calls at offsets 28 and 91 (operand starts) refer to the same
definition in that object. Its unwind record agrees with the node too.

Foundation, Rust alloc dependency. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF VAs. Reference source a36e021b603d32020e70c5ab0a9ab380f7acf764.

## What changed

The [original drop](../RE-009-node115-btree-intoiter-drop/README.md)
differed at +0xe4 and +0x121. The [signed buffer model](../RE-002-i11390-115-remaining-11390/README.md)
reproduced both conditional jumps. Rebuilding that model in isolation
also reproduced its drop here, but the 938-byte helper from the same
compilation differed at 769 fixed positions and had a different CFA
program. Matching the call address would have hidden this distinction.

The [layout search](../RE-002-node115-l1map-drop-layouts/README.md)
previously matched the helper using a 24-byte payload without this
specific caller. This probe retains those ten layouts and adds the
three original consumers of the 632-byte row. The inner release uses
the signed buffer model unchanged except for the allocator's symbol
prefix. The Rust allocator is the vendored tikv-jemallocator 0.6.0.
Two codegen units and ThinLTO keep the concrete iterator drop and the
correct iterator in the same object. The four-unit trial did not
produce this pair. I selected the build context after these comparisons.

## Comparison

| Function and exclusive end | Raw | Outside compiler fields | After peer placement |
| --- | ---: | ---: | ---: |
| 0x24842d0..0x248444b | 367/379 | 367/367 | 379/379 |
| 0x2441210..0x24415ba | 906/938 | 906/906 | 938/938 |

[build_pair.py](build_pair.py) finds the concrete `IntoIter<u64, Vec<Row>>`
drop and follows its two PLT32 relocations by symbol to the definition
in that same ET_REL file. It does not select a helper by its size or
target digest. [objects.bin](objects.bin) retains both compiler bodies
in table order with all eleven relocation fields zero. [records.json](records.json)
contains the unplaced hashes, symbols, addends, Rust panic locations and
unwind records. Both builds agree on all of these. CIE, CFA program,
extent, personality, LSDA and types are compared by the repository reader.

[verify.py](verify.py) uses nine disjoint 155-byte drop functions to
recover the direct destination and allocator slot. At +135 they call
0x2441210 and at +94 they refer to slot 0x64df4a0 for the tail jump
to the deallocator. Three other iterators starting at 0x2440350,
0x2440ab0 and 0x2440e60 supply the two file locations and the panic
slot. For each location the compiler's Rust filename, line and column
must match. The GOT references must resolve through the node's RELATIVE
entries. The verifier checks the peer instructions and digests before
placing either candidate. Only the compiler's four-byte fields are
filled, using S + A - P. No bytes from either compared body are inputs
to placement.

Every byte of the unplaced pair is flipped separately with its digest
updated. Each mutation must fail the zero-field or full comparison.
The controls also change every addend, each byte of both CIE and CFA
records and the iterator LSDA, one called symbol and all four external
bindings. The original two conditional-jump differences are checked
against the earlier object.

## Reproduce

Run at the repository root on Linux x86-64 with Python 3.12.3, Rust
1.95.0 (59807616e), build tools for jemalloc, the checked-in lockfile
and vendored inputs and the pinned capture available read-only.

```sh
p=research/work-items/RE-002-i11390-iterator-drop-pair
sha256sum -c "$p/MANIFEST.sha256"
unshare -Urn python3 -B "$p/verify.py" --build
unshare -Urn python3 -B tests/test_iterator_drop_pair_115.py
```

Without `--build` the verifier uses the stored compiler output. With it,
Cargo builds only the allocator dependency from the hl-node workspace
offline and locked. The older lock-name workspace wanted to update
its lockfile in this checkout. The new build uses a temporary target
directory. The Rust probe is compiled twice with optimization, overflow
checks and saved objects. A no-op linker prevents executable output.
Neither the model nor the node is run.

## Limits

These two bodies already have registered extents. The results add no
new extent or gate. Placement is target-assisted. The signed capacity
interpretation and the concrete type are inferred. The 24-byte payload
example shows why matching machine code does not establish a source type.
This does not reproduce the allocator, panic implementation or final
link. Next, follow the producer of the signed word at +0x58 in each
288-byte half and test which nonpositive values can actually occur.
