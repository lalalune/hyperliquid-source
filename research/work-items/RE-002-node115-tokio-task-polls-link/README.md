# RE-002 · Tokio task polls

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Twenty-one complete Harness::poll methods match all 21,685
bytes. The archived compiler bodies matched 18,182. The
[report](linked-comparison.json) retains original offsets and
digests, all jump-table states, dispatch associations, placements
and controls. The [image](linked-code.bin) and [offline log](offline.log)
follow ascending FDE order.

## Method and limits

* Withhold all 21 measured bodies. Use unmodified Tokio 1.53.1
  compiler sections and fields from the
  [vtable census](../RE-002-i3929-tokio-rayon-vtable-census/).
  The original MIT terms and comparisons remain in effect.
  No fresh build is claimed.
* Identify task tables from ELF RELATIVE records and one-step
  wrapper jumps. The +8 scheduler supplies the location and
  scheduling method or the shorter specialization's GOT slot.
  The +48 shutdown supplies the stage, completion and cell cleanup
  destinations. This is a reciprocal check against disjoint target
  bodies. The [harness packet](../RE-002-node115-tokio-task-harness-link/)
  uses these polls as witnesses in the reverse direction. Neither
  packet consumes the other packet's reconstructed image.
* Search 278-, 284- and 415-byte FDEs for the unique core calling
  that task's stage setter. For the 249-byte setter the 386-byte
  core and setter instead share a unique cleanup helper. Separate
  1,046-byte polls at 0x1479a20 and 0x147b270 agree on the common
  allocation, panic, unwind and signed TPOFF32 destinations.
* Search aligned .rodata words for two adjacent, table-relative
  four-state dispatches. The first state must start immediately
  after the unlinked poll's first indirect jump. All eight states
  must land on decoded compiler instruction starts. Apply the
  original −4 and +12 addends to each unique pair's base.
  The layouts and cohort choices are hypotheses selected here.
* The [verifier](verify.py) checks readelf intervals, Capstone
  operands, every state, source field and complete image without
  masks. Shifting 920 fields by eight bytes changes 953 positions
  in total. All 1,050 alternate jump-table or core destinations fail
  with 2,676 changes. Every one of 21,685 single-bit controls fails.

Only 21 complete poll methods are credited. Concrete task types,
exact upstream graph and whole-library equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-task-polls-link
base=48038a36a9234c5dc6a0bbcc2e71b8d0774ab2a0
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/work-items/RE-002-i3929-tokio-rayon-vtable-census \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
