# RE-002 · Two remaining queue growth slots in the L1Map cohort

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [partial helper comparison](../RE-002-node115-l1map-helper-bindings-link/partial-comparison.json)
left one GOTPCREL field open in each 271-byte Rust alloc insertion at
`0x4546250` and `0x57e9f40`. This packet supplies both. The original
[compiler section](source-code.bin) matched 501 of 542 bytes. The
partially linked sections matched 535. Both [complete placements](linked-code.bin)
now match all 542 bytes without masks.

## Independent evidence

The parent compiler build identifies seven helpers with the same
symbol and unlinked section. Each has a 206-byte dispatch with the
same compiler body hash. Exclude all seven helper FDEs from the
direct-call survey. With Capstone 5.0.7 confirm twelve separate
callers each invoke both an insertion and its paired 263-byte
tree helper. Exactly one member of the seven in each region has
multiple callers. In the first region it is `0x24bb490` with two.
The other two regions have the measured helpers, with four and
two respectively.

Two separate 671-byte callers at `0x28b5120` and `0x537d0a0`
corroborate the first and third dispatches. Their ordered thirteen
calls have the same instruction offsets and destinations after
representing the dispatch by role and a second 995-byte helper by
length. These two call graphs alone do not identify an application
type. The inference across all three regions is that the same
multi-caller role shares a growth slot.

Use the disjoint immediately preceding and following FDEs in the
first region to predict the sole intervening GOT slot, `0x64e5cf0`.
Recompute this bracket directly. The earlier
[queue order result](../RE-002-node115-l1map-queue-order-link/README.md)
used `0x57e9f40` as a witness. Its placements are excluded as inputs
here. Check the loader target is a 152-byte FDE. The other first-region
bracket yields `0x64e5d20` and fails at one byte for each insertion.

Apply the predicted fields before comparing either measured FDE.
Each of twelve individual displacements perturbed by eight differs
from the target, and both one-byte shifts fail. Verify CIE and CFI
programs and retain both [raw comparisons](linked-comparison.json).
Together with the preceding packets this completes all 34 queue
insertions added by #8298. Fourteen B-tree insertions still have 42
open fields covering 168 unequal bytes.

## Offline replay

```sh
p=research/work-items/RE-002-node115-l1map-shared-dispatch-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two independent sets of saved Rust 1.95.0 ThinLTO objects reproduced
the three outputs with `--objects`. A separate audit reconstructed
each section and verified the registry ID and target hash. Both
focused collection tests passed. No captured binary was executed.
