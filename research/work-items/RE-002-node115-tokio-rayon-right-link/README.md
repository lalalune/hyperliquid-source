# RE-002 · Rayon paired jobs on the right

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Ten complete FDEs match all 5,666 bytes, up from 4,967 before
placement. These cover six 589-byte and four 533-byte forms. The
[report](linked-comparison.json) retains source offsets and
digests, predictions and all control hashes. The [image](linked-code.bin)
and [offline log](offline.log) follow ascending FDE order.

## Method and limits

* Withhold every measured body. Reuse unchanged compiler sections
  and field lists from the [Tokio and Rayon census](../RE-002-i3929-tokio-rayon-vtable-census/).
  Its licenses, build inputs and earlier comparisons remain in
  effect. No fresh build is claimed.
* Each registry worker calls two wrappers. Their job-address
  operands select a pair of distinct FDEs. Here right means the
  job referenced by the later of these two call sites. Resolve
  its join and optional second direct call from the opposite
  member. The six earlier and four later pairs are distinguished
  by their worker sizes of 215 and 185 bytes.
* Transfer shared TLS, cleanup, panic and continuation fields
  in compiler order from separate jobs at 0x3716bf0, 0x5660010 and
  0x5660430. Apply the compiler-selected GOTTPOFF relaxation
  and the two original thread-pointer addends.
* These pairings are hypotheses selected on this binary.
  [The opposite replay](../RE-002-node115-tokio-rayon-left-link/)
  reverses the pairing. It uses disjoint original bytes within
  its own prediction, with no cross-packet image input. These
  checks are reciprocal and do not give independent evidence
  for a shared destination across both sides.
* The [verifier](verify.py) checks GNU readelf intervals, Capstone
  operands, compiler fields and complete images. No final masks
  are applied. Shifting 184 fields by eight bytes changes 198
  positions. All 60 other join or cleanup choices fail with
  124 changes. All 5,666 single-bit controls fail.

Only these ten full FDEs are credited. Concrete types, exact
upstream graph and whole-library equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-rayon-right-link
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
