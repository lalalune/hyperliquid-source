# RE-002 · Independent placements for Rust BTree leaf removal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can complete balancing helpers predict the leaf removal calls without
using any remove_kv_tracking caller? The [independent report](linked-comparison.json)
covers 20 complete remove_leaf_kv FDEs, with [36,973 linked bytes](linked-code.bin)
matching the target, up from 35,527 before linking. The separate
[finite report](finite-comparison.json) covers five more FDEs and
[9,347 bytes](finite-code.bin), up from 8,976.

## Direction of evidence

The [25 earlier rust-alloc IDs](input-ids.txt) include 16 ThinLTO and
nine collection records. The [caller study](../RE-002-node115-btree-remove-link/)
used these leaf functions as disjoint reference sites and counted none
of their bytes. Here the leaf functions become the measured subjects.
This [replay](rebuild.py) uses neither that study's caller bindings
nor its measured caller bytes to predict a leaf address. No additional
caller ranges are claimed.

The [shared resolver](../RE-002-node115-btree-bulk-link/) revalidates
28 disjoint [data endpoints](../RE-002-node115-btree-data-link/).
Those endpoints establish the data bindings for three groups of Rust
balancing helpers. All compiler helper sections must reproduce complete
target FDEs. The layout fallback is unused and the witness table for
it is empty. No measured leaf is available as its own helper or
endpoint. All references run from the data endpoints through the
balancing helpers to the leaf comparison.

## Results and limits

Each compiler leaf calls merge_tracking_child_edge once and calls
bulk_steal_left and bulk_steal_right twice each. Repeated references
to one symbol share a destination. Of 72 local helper definitions
grouped by symbol and address cluster, 62 match one complete FDE and
ten match two. Twenty callers have one complete assignment before
examining their target bytes. Their 183 GOTPCREL, 100 PLT32 and
80 PC32 fields start at zero and receive the destination minus four
minus the field VA. The complete target hashes and lengths are required.
No masks are applied.

Four ambiguous callers have eight trials each and one has two trials.
Each matches once. Choosing the nearest helper failed for four of these
five callers. The failed digests and differing offsets are retained.
Substituting another call destination invalidates all 25 comparisons,
changing 156 independent and 20 finite bytes. Substituting another
exact data copy changes 65 and 18 respectively. The initial 1 MiB
cluster radius excluded 0x35b4b90 and 0x35b52c0. A 2 MiB limit
covers both without changing the data or full helper checks.
Application type identity, other dependencies and whole-node
equivalence remain unresolved.

## Offline replay

```sh
p=research/work-items/RE-002-node115-btree-leaf-link
python3 -B "$p/rebuild.py" --objects work/target
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two original Rust 1.95.0 collections builds provided their saved
x86_64-unknown-linux-gnu/release/deps directories through
`--collection-deps`. The second replay used
`--overlay work/target/w20-unattributed-a --cc work/ubuntu-gcc13/bin/gcc`.
All four outputs repeated. No captured program ran. Rust instructions
retain their [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
