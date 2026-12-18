# RE-010 #3924 · Admission keys between try_process and Map::try_fold

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e8398345f8. Static ELF virtual addresses. Action dispatch callers,
foundation / rust-alloc dependency windows following the
[set ownership correction](../RE-010-node115-action-dispatch-owner-corrections/README.md).
No gate change.

## Evidence

Which iterator does each set collector actually drive? Every first column
calls its second column at +0x3b. The set calls the vector at +0x30
for the first two rows and +0x27 for the other eight. Both the first
and subsequent vector pulls reach the same fourth-column function.
The first call is at +0x22 and the loop call is at +0xe9 (array) or
+0xd9 (slice). The comparison covers ten vectors and two sets. Of these, 2
already have windows on main (0x5b73840, 0x5b9c710).
Those comparisons are retained for their fold and caller bindings. Only
the other 10 FDEs enter the registry from this packet.

| try_process | BTreeSet | Vec | Map fold | input |
| --- | --- | --- | --- | --- |
| 0x50f9720 | 0x5345f40 | 0x5b96280 | 0x54415b0 | one asset |
| 0x50fba80 | 0x5346220 | 0x5b6e290 | 0x5441220 | one asset |
| 0x50f9480 | 0x5346940 | 0x5b85400 | 0x543f600 | 16 B |
| 0x50f9e10 | 0x5346ee0 | 0x5b73f30 | 0x5440590 | 56 B |
| 0x50fa0d0 | 0x5345600 | 0x5b9c710 | 0x543f990 | 56 B |
| 0x50fa240 | 0x5347370 | 0x5b7d530 | 0x5440750 | 80 B |
| 0x50fa3b0 | 0x5347ce0 | 0x5b73840 | 0x5441060 | 80 B |
| 0x50fae20 | 0x5346320 | 0x5b8d520 | 0x543f2c0 | 20 B |
| 0x50fb250 | 0x53482d0 | 0x5b77870 | 0x5440910 | 20 B |
| 0x50fb610 | 0x5347860 | 0x5b96100 | 0x5441770 | 16 B |

In the array vectors the first result at +0x27 is tested against 8
and 7. Both exits store length and capacity zero and pointer value 8.
A value allocates 64 bytes, stores two words and starts with capacity
4 and length 1. More pulls use 16-byte steps. The reserve call receives
one additional item, alignment 8 and size 16. The set tests length
against zero, one and 21. Zero skips the builder, one skips sorting,
2 through 20 call 0x53e8770 and 21 or more use slot 0x64e4e10
(0x36ef540). The nonempty paths call 0x51d15f0. The latter length
cases describe generic code, without a claim that one asset can reach them.

## Implementation and comparison

[census.py](census.py) compiles the existing MIT
[asset-key Rust](../RE-010-node115-asset-key-try-fold/keys.rs) unchanged.
For each target Vec it requires a unique source Vec with the same two
fold symbols within that instance, then compares that fold's entire
444/445 bytes including bindings for resolve, error drop and resume.
This distinguishes the ten instances even where the unplaced Vec code
alone is identical. Array versus slice and Key/Error names are inferences
from those [fold comparisons](../RE-010-node115-asset-key-try-fold/README.md).
No additional fold credit.

The ordinary selector probe leaves the wrong short-sort call shape.
For the two sets, the [bridge probe](../RE-001-i3917-bridge-selection-sets/README.md)
reproduces 244 bytes with a four-word iterator. Changing its iterator and
construction to five words in temporary sources reproduces the extra
qword copy and both 253-byte extents. Its keys crate shares generics,
and the sets build uses five codegen units. This is a layout witness
with opaque iterator pulls. Its KeyA and KeyB assignments are representative.
The two probes are separate builds and do not establish a linked call graph.

| Compared FDEs | Raw equal | Equal outside operands |
| --- | --- | --- |
| 2 sets × 253 | 454/506 | 450/450 |
| 2 array vectors × 392 | 736/784 | 728/728 |
| 8 slice vectors × 376 | 2819/3008 | 2784/2784 |
| 12 total | 4009/4298 | 3962/3962 |

Zero raw-identical, twelve relocation-qualified, zero unmatched in this
selection. [bodies.bin](bodies.bin) holds unplaced compiler sections.
[census.json](census.json) preserves the target hex, exclusive ends,
source offsets, hashes, symbol and field records, calls and frame pairs.
Each function has seven four-byte fields with addend -4. PLT32 direct
destinations are checked against the calls, GOTPCREL slots against
RELATIVE addends, and the resume stub against its named JUMP_SLOT.
Compiler-local .llvm suffixes are omitted from names. No instruction
bytes are copied from the node into compiler output.

Under tools/unwind_compare_115.py eleven frame pairs agree and
0x5b8d520 has four additional trailing DW_CFA_nop bytes in the object.
CIE, personality and LSDA agree after the tool's pointer normalization.
Cleanup lands at +0xd9 for sets, +0x162 for array vectors and +0x152
for slice vectors. Each low-bit change at each target byte, both
one-byte extent errors per function and each CIE/CFA/LSDA mutation
are rejected. See [offline.log](offline.log).

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0. The verifier uses locked
offline Cargo inputs, the existing share-generics wrapper and two
fresh object builds. It never runs the probes or captured ELF.

```sh
p=research/work-items/RE-010-node115-admission-key-staging
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_action_dispatch_token_selectors_115 tests.test_action_dispatch_selection_collectors_115 tests.test_action_dispatch_asset_key_try_fold_115 tests.test_bridge_i3917_selection_sets_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --write to regenerate the two binary comparison inputs. The exact
original crate partition, upstream error layout, final pointer placement,
allocator, reserve, sorting and builder implementations, associated data
and whole-component ownership remain outside this comparison. No vtable
dispatch is observed in these twelve bodies. Next compare the 529-byte
central 0x22be440 where the first pull is inlined into the set.
