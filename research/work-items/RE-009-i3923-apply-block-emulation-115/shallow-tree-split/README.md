# RE-009 #3923 — Which split histories stay trees at height one?

ABCI on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5. Independent MIT Rust in
src/node115-abci/src/apply_block_115.rs and tests/apply_block_emulation_115.rs
in that crate. Existing Cargo.lock and dependencies. Static analysis only.

## Evidence

Change types: non-ui

Proof of change: The old split_to_deques returns None when either tree
part has 32 rows. The new split_known_shape also handles a valid height-one
tree across every cutoff. The integration hook runs the new path separately
from the historical fixture stubs. The raw 64-row input at cutoff 32
drains 32 rows and installs a tree. Digest 63 at cutoff 33 drains 33
and installs a packed 30-row ring. Both preserve each retained digest.

Observed ELF VAs and focused bytes are in target.log. The script decodes
five full FDE ranges, records their digests and checks six direct edges.
The calls at 0x4de4ab7 and 0x4de5b22 share 0x4ca3ca0. It loads height at
+8, allocates a 0x1c8 leaf and adds 0x228 internal nodes up to that height.
Both repairs compare combined child counts plus one separator against 12
(0x4ca3fef and 0x4ca412a). An empty internal root is replaced with child
zero and height decremented on the left (0x4ca4050) and right (0x4ca44c0).
Both wrappers compare each count unsigned with 31. See sibling
post-split-prefix for the small-side collectors.

Inference for well-formed trees: the 0x160 bytes before the parent pointer
fit eleven 32-byte values and the merge path fits at most eleven keys.
A 32-row survivor therefore cannot be a leaf. No level is added above
the input height, so its height must be one. The Rust map stores logical
rows independently of the descriptor height. No host internal layout read.

The raw and digest loops load the prefix count into cursor +0x40 and call
0x51e06d0 at 0x5a05e76 and 0x5a05f96 until the output pointer is zero.
The cursor decrements the remaining count before advancing. See also
RE-009-node115-root-history-owning-cursor for traversal and exhaustion.
The model counts non-null returns only. A demoted prefix uses deque cleanup.

Test results: checks.log retains tool versions, hashes, test summaries
and repository check results. The new exhaustive test covers 233 cuts
over four input lengths, including both empty sides and 31/32 boundaries.

Runtime logs: controls.log records isolated Rust replays with a 32-row
demotion mutation and a drain including the terminal null. Both must fail
shallow_history_split before the corrected run passes.

## Reproduce

From the repository root at this increment on Linux x86-64, use

```sh
p=research/work-items/RE-009-i3923-apply-block-emulation-115/shallow-tree-split
python3 "$p/trace_split.py" | diff -u "$p/target.log" -
bash "$p/controls.sh"
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --release --test apply_block_emulation_115
make verify
make catalogue-check
```

No compiled window comparison, relocation masks, registration or gate
requested. Allocator failures, unwind, corrupt native descriptors, exact
node topology and full checkpoint replay remain open. Next distinguish
height-two partitions with uniquely determined output heights.
