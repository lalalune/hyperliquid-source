# RE-002 · Tokio raw task shutdown

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Five complete raw shutdown methods now match all 1,000 bytes.
The archived compiler sections matched 846. The [report](linked-comparison.json)
retains 40 table addresses, all poll candidates, source offsets,
digests and controls. The [image](linked-code.bin) and [offline log](offline.log)
follow ascending FDE order.

## Method and limits

* Withhold all five measured bodies. Reuse unmodified Tokio 1.53.1
  sections and field lists from the
  [vtable census](../RE-002-i3929-tokio-rayon-vtable-census/).
  The original MIT terms, archived build and comparison results
  remain in effect. No new compilation is claimed.
* Find dispatch tables through the +48 shutdown slot in ELF
  RELATIVE records. All aliases must agree on the poll, deallocator
  and abort-handle release. The table at +0 identifies the poll.
  Rank all direct calls and tail jumps to other complete FDEs by
  callee length. Predict the largest two helpers in ascending
  length and require the same ordering in the poll. Omitting tail
  jumps missed the larger helper in two poll methods.
* Require agreement on the cell cleanup across poll, deallocator
  and abort-handle release. Both the table's abort-handle method
  and a disjoint counterpart at 0x2b171b0 supply the allocation,
  panic and unwind destinations. Callee ranking and table layout
  are hypotheses selected on this binary.
* The [verifier](verify.py) checks readelf intervals, Capstone
  direct transfers, all field placements and complete images.
  No masks are applied. Shifting 45 fields by eight bytes changes
  45 positions. All 60 alternate task-specific choices fail with
  200 changes. Each of 1,000 single-bit controls fails.

The denominator covers only the five raw shutdown methods.
Concrete tasks, exact upstream graph and whole-library equivalence
remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-task-raw-shutdown-link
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
