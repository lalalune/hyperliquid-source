# RE-002 · VacantEntry insertions from external node layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [replay](rebuild.py) predicts all bytes of 14 rust-alloc callers
before comparing their target bodies. Another 65 require finite search.
All are original pre-Wave-20 IDs.

| Caller classification | FDEs | Before | After | Trials |
|---|---:|---:|---:|---:|
| [Independent comparison](linked-comparison.json) | 14 | 4,303 | 4,661 | 14 |
| [Finite comparison](finite-comparison.json) | 65 | 16,422 | 17,981 | 288 |

## Question and input scope

Can an external compiler definition establish the node layout even
where no complete insert_recursing definition was found? Start from
the [223 earlier insert_entry records](../RE-002-node115-btree-entry-link/).
Exclude 75 previously predicted and 56 previously searched callers.
Of the remaining 92, thirteen need additional direct calls that are
still unresolved. The other 79 include 71 previously unplaced calls,
six earlier failed predictions, one incomplete helper and one caller
outside the earlier range rule. Earlier negative results remain intact.

The replay requires each caller to reproduce the original section
bytes and relocation tuples from its Rust 1.95.0 compiler object.
Resolve insert_recursing by external symbol in another unit of the
same build. The helper's layout comes from its complete unlinked
section, using the [node displacement check](../RE-002-node115-btree-remove-link/).
The caller and helper must agree on the two-byte length field.
The same eight distinct source Locations occur in all 79 compiler
helpers. The replay verifies their complete file paths, lengths, lines,
columns and RELATIVE path pointers.

## Independent witness selection

Exclude all measured callers. Screen complete .text FDEs of 500 through
15,000 bytes preceding the final caller. GNU objdump checks instruction
boundaries and full FDE extents for 359 matches with RIP-relative loads
of all eight Location payloads. All displacements to the same payload
within one FDE must agree. The [independent report](linked-comparison.json)
includes these sites and their hashes. The finite report binds that file
by digest. These helpers receive no new byte credit.

Group witnesses by the address of node.rs line 694 column 9. For each
caller use the nearest group ending before it. Within all eight groups,
entry.rs line 416 column 46 and node.rs line 694 column 9 enclose an
exact 24-byte copy of the caller's node.rs line 670 column 9 Location.
A second PC32 field has one exact constant binding. Native allocation
functions, error wrappers, sysroot anchors and the unwind PLT stub
are independently reverified by the [import replay](../RE-002-node115-thinlto-import-link/).
All original four-byte operands start at zero. Apply each PC32,
GOTPCREL or PLT32 binding minus four minus the field VA.

Use only witnesses matching the external helper's length displacement
and candidate array offsets. Fourteen callers have a single destination.
Their [linked sections](linked-code.bin) match every target FDE byte with
no mask. Sixty-five have two through eight destinations. Only the
[finite archive](finite-code.bin) uses target equality to select among
them. Layout agreement does not establish whole helper equality or
concrete application types.

## Controls and replay

Closest helper size, breaking ties by address, fails for 35 callers.
The reports preserve wrong digests and mismatch offsets. Substituting
another witnessed helper breaks all 79 comparisons and changes 55
independent and 176 finite byte positions. Substituting a different
valid Location copy changes 42 and 195 respectively. Other dependencies,
unresolved calls and whole-node equivalence remain open.

```sh
p=research/work-items/RE-002-node115-btree-insert-layout-link
python3 -B "$p/rebuild.py" --objects work/target
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_collections_monomorph_census_115 -v
```

Two saved collections builds supplied x86_64-unknown-linux-gnu/release/deps
through `--collection-deps`. The second replay used
`--overlay work/target/w20-unattributed-a --cc work/ubuntu-gcc13/bin/gcc`.
All four outputs repeated. No captured program ran. Rust instructions
retain the [copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
