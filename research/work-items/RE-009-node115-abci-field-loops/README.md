# RE-009 #3923 · Which loop visits the 10, 15 and 22 field ABCI roots?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f8b2d5e869. Static analysis only. Addresses are ELF virtual addresses.

## Observations

| Complete half-open extent | FDE | Slots | Visit / initialize calls | Final byte offset test |
|---|---|---:|---|---|
| 0x2607240..0x2607551 | 0xd2df54 | 10 | 0x26074ba / 0x26074e2 | 0x2607505 compares 0xf0 |
| 0x2a1ac50..0x2a1b071 | 0xd79348 | 15 | 0x2a1afda / 0x2a1b002 | 0x2a1b025 compares 0x168 |
| 0x37146b0..0x3714c6b | 0x12001e4 | 22 | 0x3714bba / 0x3714bdf | 0x3714c05 compares 0x210 |
| 0x3715cd0..0x3715feb | 0x1200238 | 10 | 0x3715f3a / 0x3715f5f | 0x3715f85 compares 0xf0 |

All four functions test the output kind and exact count before visiting.
The returns are 1 for the wrong kind, 3 for a count mismatch, 4 for success
and the first non-4 child status on failure. Each outer step advances the
output by 24 bytes. An inner slice contains one 16-byte data and descriptor
pair in each of these callers. A missing slot takes the indirect +32 method
before the +24 visit. An occupied slot goes straight to the visit. The two
variants at 0x37146b0 and 0x3715cd0 retain explicit calls to
0x41c70d0 at 0x3714be5 and 0x3715f65 and land on 0x63f0a50 for unwind.

The following receiver offsets are decimal and in visit order.

* 0x2456a50 calls 0x2607240 at 0x2456b78. Order is 0, 16, 268, 224,
  232, 216, 248, 269, 32, 240. At +32 descriptor 0x6433a08 gives the
  same 184-byte visitor and constructor pair as the first slot of
  [0x24578e0](../RE-009-node115-abci-nested-pair/README.md).
* Descriptor 0x644b690 (9944/8) points to 0x2a1ac50. Order is 0, 6976,
  7880, 8824, 9936, 9768, 9792, 9937, 9880, 9848, 9938, 9904, 9816,
  7864, 9939. First comes descriptor 0x64452b8 and its
  [record projection](../RE-009-node115-abci-record-projection/README.md)
  at 0x282bd80. Fields at 9768 and 9792 share a constructor and a 24/8
  layout but use different visitors and drops.
* At 0x3d2a0c0 inside 0x3d2a000 the descriptor is 0x6479498 (336/8).
  Its 0x37146b0 order is 328, 329, 330, 331, 272, 280, 332, 288, 296,
  88, 304, 312, 0, 168, 184, 200, 248, 216, 232, 333, 320, 136.
* At 0x3c50832 inside 0x3c50680 the descriptor is 0x6476e68 (176/8).
  Its 0x3715cd0 order is 160, 24, 32, 40, 48, 56, 64, 128, 16, 0.

## Implementation and comparison

The independent Rust model uses the node, error, allocator and test definitions
from [root groups](../RE-002-node115-elf-root-groups/groups.rs). The checker
substitutes group.rs for that file's group function in a temporary directory.
A parts-first for loop left an index comparison or unrolled the loop. Zipping
mutable slots first with the by-value array and applying try_for_each at both
levels reproduces the initial pointer load and the byte-count loop exit.
The first two functions use the small payload model. The latter two use
the larger payload and an LLVM inline threshold of 50 to keep the drop
out of line. These are compiler experiments. Neither original source spelling
nor the production build profile is inferred.

| Start | Raw equal | Equal outside RELA | Placed | Same-size indexed FDEs | Other matches before binding |
|---|---:|---:|---:|---:|---|
| 0x2607240 | 753 | 753/753 | 785/785 | 22 | 0x5206e20 |
| 0x2a1ac50 | 1013 | 1013/1013 | 1057/1057 | 11 | 0x566ff20 |
| 0x37146b0 | 1412 | 1411/1411 | 1467/1467 | 8 | none |
| 0x3715cd0 | 760 | 759/759 | 795/795 | 21 | none |

Raw total 3938/4104. The only masked fields are 38 PC32 table references
and four PLT32 calls, each four bytes with addend -4, leaving 3936/3936.
Placement writes the checked destination plus addend minus field VA to a
copy of each compiled body. Both upper twins differ in their table bindings
and receive no credit. bodies.bin contains unplaced STT_FUNC bytes in table
order. census.json preserves the FDEs, comparisons, frame data, relocation
offsets, bindings, slot hashes and input hashes. The checker validates object
table size, alignment, presence of a destructor, and visit/constructor tags
against the expected target table and RELATIVE entries. Tags only distinguish
opaque field types locally. Child methods and destructors remain external.
The matching CFI programs have identical effective length. 0x37146b0 has
four more zero padding bytes in the object. For both explicit drop paths,
rust_eh_personality remains unbound to 0x5cad7b0. LSDA presence agrees.

## Constructor cross-check

The direct call at 0x2456b5c reaches 0x26071c0 before the ten-slot visitor.
The other three descriptors carry constructor pointers at +32. A second,
independent Rust probe collects N empty slots from a range and ignores
the receiver. A push loop left a grow path for 22 elements (254 bytes).
The range collector places all 121 bytes at both 0x26071c0 and 0x3715c50,
156 at 0x2a1abb0 and 209 at 0x37145d0. All four frame checks agree. Only
GOTPCREL fields for 0x64df480 and 0x64df498 are masked and resolved to
the allocation and failure paths at 0x6355830 and 0x141e264. The constructor
records in census.json include raw object hex. Their 607 bytes receive
no new credit. Allocator internals are outside the comparison.

## Reproduce

From repository root, with no Cargo dependencies or node execution, run

```sh
d=research/work-items/RE-009-node115-abci-field-loops
bash "$d/run.sh" > work/loops.log
diff -u "$d/offline.log" work/loops.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2607240 --stop-address=0x2607551 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2a1ac50 --stop-address=0x2a1b071 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x37146b0 --stop-address=0x3714c6b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3715cd0 --stop-address=0x3715feb artifacts/node/115/hl-node
```

offline.log records the Linux tool versions and both builds. check_loops.py
runs rustc +1.95.0 with edition 2024, overflow checks, one codegen unit,
--crate-type=lib --emit=obj -O and the two flag sets printed in the log.
constructors.rs uses the root-array2048 probe flags with three codegen units,
ThinLTO and two LLVM threads. The checker compares independent builds and normalizes compiler symbol
hashes on saved JSON replay only. Use run.sh --write to regenerate the two
binary comparison inputs. To register, run bash "$d/register.sh" and make
catalogue. Registration uses register_census_delta.py and fp-abci.json.

Rust tests at optimization levels 0 and 3 cover count boundaries, leaf
rejection, ordered offsets, slot reuse and first, middle and last failures.
Swapping two repeated fields keeps a 795-byte function but fails comparison.
Corruption checks cover opcode changes, each displacement, a short frame
and swapping the two 24-byte descriptors. These four extents provide no
whole-component denominator or whole-ELF identity. No gate is requested.
Next question is how the 184-byte child at +32 is prepared by its parent
and how its destructor binds the nested visitor fields.
