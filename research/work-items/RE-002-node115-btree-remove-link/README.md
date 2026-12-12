# RE-002 · BTree removal calls from node layout

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) predicts a unique leaf helper for 43 of 109
rust-alloc remove_kv_tracking functions before comparing their bytes.
All 43 [complete caller sections](linked-code.bin) match the target.
The other 66 require target comparisons to select a binding. All IDs
are from earlier censuses and precede Wave 20.

| Evidence | Callers | Before | After | Trials |
|---|---:|---:|---:|---:|
| [Independent](linked-comparison.json) | 43 | 30,663 | 31,015 | 43 |
| [Finite search](finite-comparison.json) | 66 | 48,516 | 49,043 | 204 |

## Compiler and reference evidence

The [earlier ThinLTO](../RE-002-node115-thinlto-import-link/) and
[collections](../RE-002-node115-collections-monomorph-census/) builds
supply 74 and 35 complete compiler sections. Each must reproduce its
original bytes, hash and relocation geometry. Each emits two PLT32
references to one remove_leaf_kv symbol. One has two additional GOTPCREL
references to memcpy, independently bound from the named dynamic import.
All signed four-byte fields start at zero and use the predicted binding
minus four minus the field VA. No field is masked in any comparison.

The compiler section for the first locally defined leaf helper supplies
a 25-byte panic block. Two PC32 operands refer to the error about an
empty internal node and the Location at node.rs line 1360 column 31.
The compiler literal has seven exact copies. The complete source path,
length, line, column and RELATIVE path relocation yield seven matching
Location records. The last operand points to the GOT slot for panic_fmt,
revalidated from the [Rust sysroot](../RE-002-node115-std-census/).

The witness scan excludes every measured FDE. Within the preceding
256 KiB of each caller the resolver finds 137 separate FDEs containing
the complete linked panic block. GNU objdump must decode all instructions
and end exactly at each FDE boundary. The replay checks both loads, the
immediate move and the indirect call at their instruction boundaries.
A witness retains its full extent, hash, block offset, payload addresses
and layout observations. No byte credit is claimed for these helpers.
Matching the block and field layout does not imply whole helper equality.

## Node layout and controls

The length field on the BTree node is a two-byte load. For each unlinked
caller and each disjoint witness, take the most frequent non-stack,
non-RIP-relative displacement among movzwl instructions. Reject ties.
Matching on that displacement alone yields 23 unique predictions.

A possible second array starts at eight plus eleven times an element
width. Compare the sets of memory displacements of that form strictly
between eight and the two-byte field preceding the length. This yields
20 more unique predictions. The rule is a layout hypothesis specific to
these objects. A compatible displacement need not establish an array's
identity. The same layout can arise from different types.

Thirty callers still have two candidates, 24 have three and 12 have
six. Each has one matching placement in the [finite archive](finite-code.bin).
Only that subset uses byte equality to choose a binding. The nearest
preceding witness with a matching length offset alone fails for 59
callers. Both reports retain the failed prediction digests and differing
offsets. A separate substitution with another witness breaks every
comparison and changes 302 independent and 294 finite byte positions.
The original type identities, other dependencies and whole-ELF equality
remain unresolved.

## Offline replay

```sh
p=research/work-items/RE-002-node115-btree-remove-link
python3 -B "$p/rebuild.py" --objects work/target
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_collections_monomorph_census_115 -v
make verify catalogue-check
```

Pass `--collection-deps` with the x86_64-unknown-linux-gnu/release/deps
directory from a saved original collections build to reuse it. Two
independent Rust 1.95.0 collections builds reproduced all four outputs.
The second replay preferred overlapping earlier compiler objects via
`--overlay work/target/w20-unattributed-a`. No captured program ran.
Rust sections retain the [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
