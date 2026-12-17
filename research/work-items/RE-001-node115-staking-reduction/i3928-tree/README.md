# RE-008 #3928 staking descriptor selection and ordered tree reduction

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 064e946b7a7744a0a587e444daafc76bbf6e30c2 had ring traversal and no
tree traversal. Independent MIT Rust project_descriptor in
src/node115-staking-projection/src/lib.rs now selects either representation
from the 72-byte nested value. Cargo.lock and dependencies unchanged.

## Reproduce

From repository root on Linux x86-64. Only the newly built probe runs natively.
The log records versions, source hash, FDE ranges, bytes and comparisons.
The script uses rustc -O edition 2021 and the existing static interpreter.
It runs the sibling i3928-ring replay against the current source first.
For that sibling's original source digest use b2315ad32163cef5f76fb4aa307c3d11595cdd23.

```sh
q=research/work-items/RE-001-node115-staking-reduction/i3928-tree
python3 "$q/replay.py" | diff -u "$q/offline.log" -
cargo test --locked --offline --manifest-path src/node115-staking-projection/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui
Test results: 9 Rust tests passed. Repository verification and catalogue check passed.
Proof of change: 0/2043 mismatched 48-byte outputs at the unified descriptor boundary.
Runtime logs: [offline static replay](offline.log). No captured execution.

ELF VAs. Reuse the sibling's setup and successful outer yield premise inside
0x36c7b30..0x36c7f6d. At 0x36c7dbc..0x36c7df2 a first word of 2^63
selects the tree path. A null root at +8 forces zero remaining even when
+24 is nonzero. Otherwise +16 supplies height and +24 remaining. The call
0x36c7ea9 enters 0x4351de0..0x4351f56. At 0x4351f13 this calls the iterator
FDE 0x37c4430..0x37c4644. No stub on either edge. Stop before append at 0x36c7ee4.

The iterator decrements remaining at +64 and descends via +0x140.
At exhaustion of a node (u16 length +0x13e) it ascends via +0 and
uses the child's u16 edge +0x13c as the parent index. The parent value
itself contributes before descent through +0x148 + 8*index. The yielded
pair at 0x37c45f1..0x37c4602 implies key +0x60 + 20*index and value
+8 + 8*index. Eleven value slots fit before the key array. Only the
value is dereferenced by the reducer, with carry saturation at 0x4351f22.

## Implementation and comparison

792 synthetic tree cases cover null, leaves of widths 1..11 and trees of
height one and two with five entries per non-root node. Vary remaining
from zero to the full count for each non-null shape to expose order,
including synthetic partial counts with distinct values and overflow cases.
The other 1251 cases exercise the ring through the same descriptor API.
The previous 5000-step replay budget was insufficient for the longest tree,
so this packet uses 20000. Value displacement, right-child displacement
and carry mutations each change the output. The ring replay also retains
its indistinguishable head equality control.

## Results and limitations

The resolver supplies valid native storage. Rust checks missing storage,
extent and exhausted traversal as local guards. It assumes consistent links
and does not validate arbitrary graphs or reproduce indirect panic calls.
Height >= 8 unrolled paths, key contents, outer lookup and append remain
unverified. No compiled identity comparison, masks, registration or gate
requested. Next check the outer yield from 0x37c5530 into the descriptor.
