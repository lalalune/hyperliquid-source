# RE-005 #3907 · Parent storage after address compaction

Serialization, Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5c89a9eeb5f5c487d8aafd9991eab5771b0af1e5. Independent Rust in
src/node115-bincode-container-codec/src/lib.rs and tests/parent_storage.rs.

## Reproduce

From repository root with versions in offline.txt run

    n=research/work-items/RE-005-node115-part-serialization-29-proof/parent-storage
    bash "$n/run.sh"
    (cd "$n" && sha256sum -c MANIFEST.sha256)

Change types: non-ui. Runtime logs: offline.txt (checkout prefix removed).
Only static analysis and local Rust fixtures. No target execution.

## Evidence and implementation

Proof of change: the base stopped at an ordered Vec. decode_parent_certificate
now returns the collection chosen by the shared certificate reader, including
for timeout inputs before their second vector. ELF VA 0x2e3c4b0 calls the
compactor from parent-row-order. The reload at 0x2e3c4bf supplies the length
to CMP/JBE. The small path passes capacity, pointer, zero head and length
to VecDeque::shrink_to with minimum zero. The large path passes an iterator
ending at pointer + 96 * length to BTreeMap::from_iter and sets the first
word to 2^63. The result occupies the first 32 output bytes. Collection
names follow the existing rust-alloc comparisons. Replay checks all three
complete FDE hashes against the catalogue and decodes the dispatch edges.
See also RE-005-node115-serialization-qc-inline-votes.

## Results and limitations

Test results: 27/27 in each locked profile. Seven fixtures check ordering,
payload, suffix and budget, including 65 to 64 and 130 to 65. Changing
the comparison to strict or flipping the low limit bit fails. Two builds
agree on entry size 96, field offsets 0/24 and map size 32. These are
layout checks only. Exploratory single-crate helper probes with rustc -O
produced larger bodies (403 vs 376 and 3905 vs 402). No new byte comparison
credit, masks or gate. Enum ABI, allocation failure, relocation, unwind and
whole-ELF identity remain open. Next follow timeout rows at 0x2e3c7e8.
