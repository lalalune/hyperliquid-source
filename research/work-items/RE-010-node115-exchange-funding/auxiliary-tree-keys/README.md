# RE-010 #3919 exchange auxiliary tree to borrowed keys

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 84eb8aee542442f212baa23f088f3135a01345e5. From repository root

    p=research/work-items/RE-010-node115-exchange-funding/auxiliary-tree-keys
    bash "$p/run.sh" >work/tree-keys.log
    cmp "$p/offline.log" work/tree-keys.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: auxiliary-filter covered wrapped slices and manually repeated
filter calls. This comparison follows both real vector collection loops through
their short sorts from a nonempty admitted tree. At ELF VA 0x54b78d6 or
0x2be0b06 header word 1<<63 selects the tree. The filter calls at 0x543ef43
and 0x294c743 reach registered rust-alloc iterators 0x51347f0 and 0x2388170.
Keys occupy node +8+8i, values +96+8i. Only RAX reaches the pointer vector.
A parent separator participates once between its two children. Modes other
than two retain both special keys. At 0x5346e51 or 0x22c0844 the builder
receives the sorted pointer range. Empty filtered results bypass it.

Runtime logs: offline.log includes source hashes, versions, FDEs, target
bytes and common raw rows after exact caller agreement. Each row gives
mode, split (zero for leaf, otherwise separator index), count and ordered
keys, then output length and keys. Values are 1000 plus input index.
The interpreter contracts successful 32-byte allocation and in-place
capacity doubling. No captured execution. compare.rs uses sample and
auxiliary_entries from src/node115-funding-read-reset and checks key
reference identity inside the Rust map.

Test results: 1176/1176 per caller and Rust profile including 1074 with
two children, seven crate tests per profile. Both exclusion mutations
and a key-to-value address mutation detected. No masks, compiled match,
new registration or gate. Constructed valid tree inputs assume prior
promotion. Allocation failures, long sorts, deeper trees and subsequent
builder behavior remain open. Next follow both builder calls.
