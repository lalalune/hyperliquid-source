# RE-002 · Rayon join closures

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Seven complete FDEs match all 7,408 bytes, up from 6,690 before
placement. Three are 1,212 bytes and four are 943 bytes. The
[report](linked-comparison.json) retains source offsets and
digests, predictions and all control hashes. The [image](linked-code.bin)
and [offline log](offline.log) follow ascending FDE order.

## Method and limits

* Withhold every measured body. Reuse unchanged compiler sections
  and field lists from the [Tokio and Rayon census](../RE-002-i3929-tokio-rayon-vtable-census/).
  Its licenses, build inputs and earlier comparisons remain in
  effect. No fresh build is claimed.
* Match each long join to a separate worker. Chase the second
  wrapper and job to the complementary join. Follow that join
  to its job, consumer and finish helper. The consumer calls the
  same worker. The wrapper’s cleanup identifies the two repeated
  drop sites. For the short joins both wrapper paths identify
  the same entry and both direct arms share a complementary join.
  The consumer and the job there agree on their direct helper.
* Use the compiler’s stack initialization and drop argument
  to infer the state field. The long joins use 0x70 − 0x30.
  In [0x3ce0000, 0x3d40000), select the unique cleanup reading
  that field in its prologue and directly calling or tail jumping
  to the same leaf as the wrapper cleanup. Short joins use
  0x40 − 0x10. In [0x5630000, 0x5640000), require the initial
  compare of this field with two. An independent 943-byte
  variant at 0x544a960 instead uses 0x48 − 0x10 and selects a
  different cleanup. Use it and 0x3b8c650 for common fields.
* Ranges, helper roles and stack associations are hypotheses
  selected on this binary. Neighboring worker and job replays
  share reciprocal constraints. Each prediction excludes all
  seven measured bodies and every reconstructed image.
* The [verifier](verify.py) checks GNU readelf intervals, Capstone
  operands, compiler fields and complete images. No final masks
  are applied. Shifting 188 fields by eight bytes changes 189
  positions. All 76 other same-role choices fail with 149
  changes. All 7,408 single-bit controls fail.

Only these seven full FDEs are credited. Concrete types, exact
upstream graph and whole-library equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-rayon-joins-link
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
