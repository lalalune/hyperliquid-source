# RE-008 #3926 — Which sort does each quorum input compile to?

Consensus, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference be50e7e17ea468b63c0ccec5af5a6b158a127b9d. Static comparison of
the existing independent src/node115-stake-count-gate/lib.rs and the
new tests/collector_sort.rs. No captured execution.

## Reproduce

From repository root run
`bash research/work-items/RE-008-node115-stake-count-gate/collector-sort-edges/run.sh`.
See result.log for tool versions, input hashes, emitted edges, both short
images and debug/release Cargo results with the component lockfile.
The two ThinLTO builds compare selected object sections and relocation
tuples. Only the Rust tests execute. Temporary files go under work/collector-sort.

## Evidence

Linked ELF VAs, FDEs in result.log. The original caller invokes 0x22bdfa0
at 0x28aa136 and 0x28aa2a3. After empty and singleton handling (parent
native/22bdfa0.objdump), 0x22be3b8 splits at 21 elements. The short call
passes start index one. The long indirect call uses RELATIVE slot
0x64e4df8. In the Rust build both evaluate calls reference a single
BTreeSet FromIterator specialization, whose split at 420 bytes corresponds
to 21 complete keys. Its two PLT32 calls identify the short and long
specializations independently of the target registry.

The short body compares 20 bytes through RBP at 0x26c8992 and
0x26c89db, shifting only on negative results. The only placement is
GOTPCREL at +62, S + A - P with S the dynamic memcmp slot and A = -4.
Wrong slot and shortened comparisons must fail. The test rotates a
distinct high byte through each key position and both collections.
With only the repeated low key present, 2/3 stake and 1/2 count are
strict ties. Adding the high key must pass at every position. Repeats
exercise the collector, without asserting that source maps admit duplicates.

## Results and limits

Previously the caller packet stopped at the sort entries. The gate now
reproduces 234/238 raw and 238/238 placed bytes of the short FDE.
Both differential test profiles pass. The long build is 279 versus
326 bytes, with no aligned comparison. The collector itself differs
(slice versus physical iterator). No allocator, unwind, full gate,
vtable or ELF identity claimed. Attach to existing rust-core entries
node115-coll-w12-26c8910 and node115-coll-w12-4f3cef0 without adding
coverage. Next resolve scratch allocation and eager mode on the long arm.
Repository verify stopped at an unrelated src/evm-rpc/src/handlers.rs
packet digest mismatch.
