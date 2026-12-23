# RE-005 #3907 · Where does a timeout parent end?

Serialization fork, Linux x86-64 #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9650eb1c6f132545f1c6b10cada4a873f5a2489e.
Independent Rust in src/node115-bincode-container-codec/src/lib.rs and
tests/parent_timeout.rs. Names inferred. Change types: non-ui.

## Reproduce

At repository root with versions in offline.txt run

    t=research/work-items/RE-005-node115-part-serialization-29-proof/parent-timeout-map
    bash "$t/run.sh"
    (cd "$t" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.txt (checkout prefix removed). Two optimized object
reports must agree. Static ELF reads and local Rust only.

## Evidence and implementation

Proof of change: parent-storage returned before the second vector.
decode_through_parent now distinguishes an absent vector from a present
empty map and consumes the timeout rows through the second normalization.
See parent-prefix for the original dispatch and parent-rows for shared
limb reservations. ELF VA 0x2e3c7d9 supplies 0x2935960 via RDX to
0x232c8a0. R14 saves it through the indirect call at 0x232ca19.
Count times 104 and counter addition branch on overflow before the
store at 0x232c8f8. The limit comparison follows the store. Allocation
initially caps at 10082 rows. The refund at 0x232ca06 precedes the
address, compact word and shared tail calls. A completed row costs
20 + 8 + 64 + 1 = 93, with later reservations retained on failure.
The object references in the log preserve that call order.

Short and long paths compare 20 bytes through memcmp. Stability follows
the sort attribution in RE-005-node115-serialization-timeout-inline-votes.
The compactor called at 0x2e3c83f retains the last equal row. JBE at
0x2e3c85a selects deque storage through 64 distinct keys.

## Comparison and limitations

Test results: 31/31 per locked profile. New cases cover 183 cuts by budget,
27 invalid markers, three length failures, direct and empty parents, six
map sizes and two budgets with matching keys in different vectors.
Timed callback object 399 vs 375 target bytes. Compactor 240 raw equal
at corresponding offsets across 551 object and 639 target bytes. No
relocations in that object section. No byte masks. All 78 normalized
nodes agree. Replay follows flag-ordered branches, omits unreachable
NOPs and treats MOVUPS/MOVDQU with identical operands as unaligned moves.
At the second equality test the copy and swap blocks use different
instruction widths. Replay verifies the final origins of all 208 bytes
for disjoint rows before collapsing each block. Scratch registers and
intermediate access order are excluded. Five bit changes are rejected.
This checks the movement of valid rows, not general machine equivalence.

Shared checks on the earlier checkout failed on src/node115-frame-stream/src/lib.rs
(make verify) and RE-001-node115-parallel-row-scans/bodies.bin (make
catalogue-check). No changes there. Allocation failure, drop and unwind,
sort internals, caller ABI and whole ELF remain open. No registration or
gate requested. Next trace the first field after the parent in 0x2cdc130.
