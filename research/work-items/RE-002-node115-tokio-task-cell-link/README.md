# RE-002 · Tokio task cell creation and core methods

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Cell::new, Core::poll and Core::set_stage match all 908 bytes.
The archived compiler sections matched 774. The [report](linked-comparison.json)
retains original source offsets and digests, both task tables,
both cleanup alternatives and all field predictions. The [image](linked-code.bin)
and [offline log](offline.log) follow ascending FDE order.

## Method and limits

* Withhold all three measured bodies. Reuse the unchanged Tokio
  1.53.1 compiler sections and relocation lists from the
  [vtable census](../RE-002-i3929-tokio-rayon-vtable-census/).
  No fresh build is claimed. The original MIT terms, harness inputs
  and comparisons remain in effect.
* Find the two task tables whose five-byte poll wrappers reach
  disjoint harnesses calling the measured Core::poll and reaching
  Core::set_stage five times. The constructor caller 0x15e6260
  reaches the scheduler used only by the first table's +8 slot.
  This relies on matching the tail jump as well as direct calls.
  The [task poll comparison](../RE-002-node115-tokio-task-polls-link/)
  checks these harnesses in the reverse direction. Only independent
  target callers enter this placement.
* Locate 183-byte cleanup guards calling the same 180-byte payload
  destructor twice at offsets 32 and 103. Two candidates survive.
  Match the scheduler release slot of the table's +16 deallocator
  to the cleanup guard. Both guards agree on payload destruction.
* Two other constructors agree on allocation, failure, unwind and
  panic. Two other core methods agree on the unexpected-stage
  message, source location, TLS displacement, registration and
  cleanup. Preserve the compiler's r12 selection when relaxing
  GOTTPOFF to a signed immediate. The table and cleanup associations
  are hypotheses selected on this binary.
* The [verifier](verify.py) checks readelf intervals, Capstone
  operands, task table references, compiler fields and complete
  images. There are no masks. Moving each of 32 fields eight bytes
  changes 33 positions. Substituting the other table or guard
  changes four positions in total. All 908 single-bit controls fail.

Only these three complete FDEs are credited. Concrete tasks,
exact upstream graph and whole-library equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-task-cell-link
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
