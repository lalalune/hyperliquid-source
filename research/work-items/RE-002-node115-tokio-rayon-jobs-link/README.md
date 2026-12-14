# RE-002 · Rayon stack jobs

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Eight complete FDEs match all 4,196 bytes, up from 3,708 before
placement. These cover seven 493-byte forms and a 745-byte form. The
[report](linked-comparison.json) retains source offsets and
digests, predictions and all control hashes. The [image](linked-code.bin)
and [offline log](offline.log) follow ascending FDE order.

## Method and limits

* Withhold every measured body. Reuse unchanged compiler sections
  and field lists from the [Tokio and Rayon census](../RE-002-i3929-tokio-rayon-vtable-census/).
  Its licenses, build inputs and earlier comparisons remain in
  effect. No fresh build is claimed.
* Each distinct join takes the address of the job and directly
  invokes its helper. For the longer joins a second direct call
  confirms the same destination. The four 943-byte joins are also
  separate census entries. Any reverse predictions using these
  jobs offer reciprocal evidence only. No predicted image is an
  input to another prediction.
* Transfer cleanup roles in compiler field order from the
  separate 578-byte job at 0x2a129f0 with a repeated deallocation
  on the 745-byte form. Two site pairs independently identify the
  other codegen unit’s panic and arithmetic locations. Preserve
  the compiler’s two TLS addends. These pairings are hypotheses
  selected on this binary.
* The [verifier](verify.py) checks GNU readelf intervals, Capstone
  operands, compiler fields and complete images. No final masks
  are applied. Shifting 137 fields by eight bytes changes 142
  positions. All 56 other helper choices fail with 177 changes.
  Single-bit changes fail at every one of the 4,196 positions.

Only these eight full FDEs are credited. Concrete types, exact
upstream graph and whole-library equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-rayon-jobs-link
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
