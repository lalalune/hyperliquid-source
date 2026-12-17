# RE-002 · Tokio join, completion and shutdown

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Nineteen slow join-handle releases, nineteen task completions and
eighteen shutdowns match 25,545 of 25,545 bytes. The archived
compiler bodies matched 21,352. The [report](linked-comparison.json)
retains 21 dispatch tables, original source offsets, hashes, all
predictions and controls. The [image](linked-code.bin) and
[offline log](offline.log) follow ascending FDE order.

## Method and limits

* Withhold all 56 measured bodies. Reuse unmodified Tokio 1.53.1
  compiler sections and relocation lists from the
  [vtable census](../RE-002-i3929-tokio-rayon-vtable-census/).
  The original MIT terms, build inputs and earlier comparisons
  remain in effect. No fresh build is claimed.
* Locate the task dispatch tables by their independent poll
  entries. Follow a single five-byte direct jump when present.
  Slots +32 and +48 identify the join release and shutdown.
  The poll field list identifies the matching completion and
  supplies the task-specific cell and stage cleanup destinations.
  Require a unique association for every measured method.
* Two more tables supply complete triples outside this comparison.
  Require agreement on the shared panic, location, scheduler,
  allocator, unwind and thread-local destinations. Account for a
  reordered panic path in the 417-byte join methods and a shorter
  scheduler path in the 584-byte completion. Apply the 112 TPOFF32
  fields with signed displacement −1,120 and original addends
  0 or 8. The table layout and field associations are hypotheses
  selected on this binary.
* The [verifier](verify.py) checks readelf extents, Capstone
  operands, associations, source fields and complete images.
  No final masks are applied. Shifting each of 1,069 fields
  by eight bytes changes 1,102 positions. All 2,220 alternate
  task-specific choices fail with 6,050 changes. A separate
  bit flip at each byte fails in all 25,545 cases.

Only the 56 full FDEs are credited. Concrete tasks, callers,
exact upstream graph and whole-library equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-task-harness-link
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
