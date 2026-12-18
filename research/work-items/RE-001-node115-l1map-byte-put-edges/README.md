# RE-001 #3906 · Which helpers come from the byte update build?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 1a73f8c728, packet RE-001-node115-l1map-byte-put.
The caller comparison left the identities of its equal-length helpers open.
This replay follows the two calls to equal-length helpers in the lane through
their actual object symbols. It never chooses a candidate by length or body
similarity. Both targets already have rust-alloc comparisons, so this adds
no windows or gate credit.

## Evidence

ELF virtual addresses, mapped through PT_LOAD. The `update` wrapper references
the u8 instance of L1Map::put [0x3cd8900, 0x3cd8d2c). Both of the following
E8 calls are checked against that instance's RELA table and the linked
node instructions. Each destination spans one .text FDE and the entire
corresponding object FUNC section.

| Call | Destination | Raw equal | Equal outside RELA | Unwind |
| --- | --- | ---: | ---: | --- |
| 0x3cd89c7 | [0x3daa110, 0x3daa391) | 586/641 | 585/585 | Equal CFI and 64 LSDA bytes |
| 0x3cd8a86 | [0x4556d70, 0x4556e91) | 289/289 | 289/289 | Equal CFI, no LSDA |

* For the tree-to-vector conversion, 0x3daa12a scales by 16, 0x3daa255
  loads a byte and 0x3daa25e stores it. The five calls at 0x3daa236,
  0x3daa286, 0x3daa2f4, 0x3daa326 and 0x3daa376 bind to the **same**
  dying_next symbol as both caller edges and resolve to 0x3907b70. This
  checks binding consistency only. That helper's build is 850 bytes and
  its target 834. The other direct internal call at 0x3daa2ca targets
  0x43bd910. Its body is outside this comparison.
* The ring search reads the length at +24, splits the wrapped case at
  0x4556d9a, and compares an unsigned 64-bit key at 0x4556da6 and
  0x4556de3 with a 16-byte row stride. The empty path goes to 0x4556e14.
  The search code does not identify the byte as a flag.
* The parent packet tests promotion at a miss with 64 rows and demotion
  below 32. Matching these helpers does not distinguish bool from u8.

## Why the ring insertion differs

The same object references insert_mut at 0x3cd8b4e. Its helper is 268
bytes against the 269-byte FDE [0x4548df0, 0x4548efd). The first
difference in instruction size is at +0x2c. The object uses a five-byte
direct call to grow, while the target uses a six-byte indirect call
through slot 0x64eacb8, RELATIVE to 0x4561050. The two preceding jumps
at +0x10 and +0x27 cross that call and their displacements each increase
by one. Both paths still go to the corresponding instructions.

The replay decodes both complete bodies in order. Other than those jumps
and the grow call, the only differences are four-byte operand fields for
two calls to 0x45740a0, the message and Location, and the panic slot.
It checks the message "index out of bounds" and the same 94-byte path,
line 2431, column 9. This is an **extent mismatch**. There is no aligned
byte score, padding, instruction replacement, or inference about the
reason for the linkage choice. The node already has a separate
node115-rsc-4548df0 comparison.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and rustc +1.95.0. No node execution. Only the parent's
host tests run. The compiler options and two clean ThinLTO builds are in
offline.log. The MIT replay reuses the parent's exact build, ELF and
comparison routines and adapts its CFI check to the collector's LSDA.

```sh
p=research/work-items/RE-001-node115-l1map-byte-put-edges
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

For initial capture add `--write` to the Python command. helpers.json
retains raw object bodies, both hashes, FDE and CIE bytes, exception data,
symbol names, destinations and, for the equal-length pair, the 14 four-byte PC-relative fields
(types 4 and 9, addend -4). Only those fields can differ. Check the
decoded targets, allocation and cleanup slots, unwind PLT import and
personality slot separately. The two builds agree. One-byte shifts, short
and long bodies, a flipped bit at every byte and swapped allocation
bindings are rejected.

## Limits

The independent comparisons at 0x3daa110 and 0x4556d70 remain in the
registry under node115-rust-vendor-w5-rust-alloc-3daa110 and
node115-foundation-map-search-4556d70. This packet adds their connection
to the caller. The tree collection, ring insertion and dying_next size
differences persist. No allocator implementation, recursive helper closure,
vtable, data placement or whole-ELF identity claim. Next compare the two dying_next cleanup paths to locate the 16-byte difference.
