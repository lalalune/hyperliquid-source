# RE-001 #18115 · Consensus proposer fallback byte origins

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ed6b65e554f20875277bbc0a645896e6931af8d6. Reviewed PR #18116
3ea2c2b5f541304b6ae4da13b99734195f9ff5b9 by static diff only.

## Question and result

The parent records.json binds proposer_selection. RE-008-proposer-selection-115/PROOF.md
already derives the pool order and delayed pruning. Main already tests the two
member case. This check independently follows the byte origins through the
overlapping output stores. Could pruning before append erase the zero key?
For a sorted pool [(30,A),(0,B)] the stored 60 bytes are exactly A,B,A.
The proposed positive-only filter would give A,A,A on that batch.

## Replay

Run at repository root with Python 3.12.3 (assertions enabled), Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0 (59807616e). Only reconstructed Rust tests
run. No captured executable runs.

```sh
d=research/work-items/RE-008-node115-consensus-crate-map/i18115-zero-fallback
python3 "$d/trace.py" | diff -u "$d/trace.log" -
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml --lib proposer::tests
```

trace.log contains readelf -wf records, complete FDE decode hashes and focused
Capstone bytes in ELF VAs. tests.log retains the test summary. No masks.

## Observations and inference

The call at 595d6b8 reaches 5acbdf0 (first and subsequent count stores
5acbf4d and 5acbfac). Given its sorted result, event tag zero at 595dcc7
takes 595dd10. An empty pool skips the append. Otherwise 595dc5c established
the first key pointer. SETNE and shift select the second row for length >1.
CMOVE wraps the next pointer at the end. CMP/ADC with -1 leaves a zero count
at zero without branching around the key copy. The stack snapshot spans
+c0..+fb inclusive. For length two the short sort at 595df32 follows the
snapshot. Both sort returns reach 595ddd4. The zero suffix scan changes the
live length, then 595de50 stages the saved bytes. At 595debe the final 16
bytes are written first. The store at 595dedf overlaps offsets 44 through 47
with identical origins. All six tested lengths preserve 60/60 labels apiece.
In-memory displacement flips on both second-key loads and the tail store
are detected. The original ELF remains unchanged.

The replay supplies pointer arithmetic from the indicated instructions and
tracks only key moves. It assumes valid allocations, capacity for three keys,
and normal helper returns preserving the snapshots. It checks branch targets,
not helper internals, the long sort slot, allocator, relocation closure or a
compiled Rust byte match. No new registration or acceptance gate. The next
question is which absolute round residues expose the retained key.
