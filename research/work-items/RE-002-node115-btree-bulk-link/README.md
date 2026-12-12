# RE-002 · BTree bulk insertion and balancing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How many Rust bulk insertion and ancestor repair callers can be placed
from disjoint balancing helpers? The [independent results](linked-comparison.json)
give one destination per call in 38 complete [compiler sections](linked-code.bin).
The [input list](input-ids.txt) includes another four callers with two
equally qualified helper addresses. Only the [finite search](finite-comparison.json)
uses target equality to choose their bindings.

| Method | FDEs | Before | After |
|---|---:|---:|---:|
| bulk_push, independent | 25 | 44,548 | 46,445 |
| fix_node_and_affected_ancestors, independent | 13 | 16,774 | 17,627 |
| bulk_push, finite | 4 | 7,018 | 7,322 |

## Inputs and data references

The [replay](rebuild.py) requires the source hash, bytes and RELA tuples
from the [earlier ThinLTO](../RE-002-node115-thinlto-import-link/)
compiler objects. All records are pre-Wave-20 rust-alloc windows. The
independent callers use 416 GOTPCREL, 203 PC32 and 76 PLT32 operands.
Every field starts at zero and receives its binding minus four minus
the field VA. Named imports, the unwind PLT stub, native allocation
helpers, Rust allocation error wrappers and sysroot panic anchors
are rechecked. All final comparisons require the exact target FDE
extent, digest and bytes with no mask.

Recheck both ends of 14 [earlier BTree runs](../RE-002-node115-btree-data-link/).
Each endpoint must retain its source and target hashes, full relocation
qualification and original PC32 references. For insert_recursing,
group the bulk_steal_left, bulk_steal_right and merge_tracking_child_edge
runs within 1 MiB. All shared payload addresses must agree. Three
clusters meet the test. Use the closest cluster start within 2 MiB.

The anchor for node.rs line 240 column 77 lies 96 bytes after the
entry.rs line 416 column 46 record and 72 bytes before node.rs line
1876 column 5. Expected copies of node.rs line 367 column 9 and line
1360 column 31 are 144 bytes before and 24 bytes after the anchor.
Each must reproduce the complete file path, length, line, column and
RELATIVE pointer. For a missing literal, use the last complete matching
copy before the known assertion about source and destination lengths.
The first replay stopped at the 25-byte literal because the earlier
resolver required at least 32 bytes. The local check now handles that
complete relocation-free section and enumerates all nine exact copies.

## Balancing helpers and controls

For each local compiler helper, place the entire section at matching
.text FDEs within 2 MiB of its first selected caller. Exclude every
measured FDE. Grouping definitions by symbol and cluster yields 51
cases. Thirty-four have one full match, three have two and fourteen
have none. Those fourteen include all thirteen right helpers for
ancestor repair and one left helper. No complete helper match is
claimed for them.

For these missing helpers the disjoint witness must load the complete
set of eight left or six right data addresses. GNU objdump verifies
the full instructions and RIP-relative loads in 37 left and 97 right
FDEs, all 351 through 2,799 bytes within 1 MiB of their cluster.
The [layout check](../RE-002-node115-btree-remove-link/) requires the
same length displacement and possible second array offsets as the
unlinked Rust helper. Each missing helper then has one candidate.
All addresses are fixed before comparing the independent callers.

The four [finite sections](finite-code.bin) each match one of two
complete link trials. Choosing the nearer helper failed twice.
The report retains failed digests and offsets. A wrong call binding
invalidates all 42 comparisons, changing 145 independent and eight
finite bytes. Substituting another copy of a data payload changes
124 and 13 respectively. No extra credit is taken for helpers.
Concrete types, helper variants and other dependencies remain open.

## Offline replay

```sh
p=research/work-items/RE-002-node115-btree-bulk-link
python3 -B "$p/rebuild.py" --objects work/target
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two replays supplied saved Rust 1.95.0 collection build directories
through `--collection-deps`. The second used
`--overlay work/target/w20-unattributed-a --cc work/ubuntu-gcc13/bin/gcc`.
Both produced identical reports and archives. No captured program ran.
Rust instructions retain their [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
