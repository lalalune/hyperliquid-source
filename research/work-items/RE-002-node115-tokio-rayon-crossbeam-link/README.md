# RE-002 · Crossbeam and Rayon folder cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Seven complete FDEs match all 1,615 bytes, up from 1,363 before
placement. These are three deferred cleanups, a deque steal,
epoch handle access and two Rayon folder completions. The
[report](linked-comparison.json) retains source offsets and
digests, predictions and all control hashes. The [image](linked-code.bin)
and [offline log](offline.log) follow ascending FDE order.

## Method and limits

* Withhold every measured body. Reuse unchanged compiler sections
  and field lists from the [Tokio and Rayon census](../RE-002-i3929-tokio-rayon-vtable-census/).
  Its licenses, build inputs and earlier comparisons remain in
  effect. No fresh build is claimed.
* Independent deque and handle witnesses at 0x432c0c0 and
  0x432c2b0 agree on the thread-pointer displacement −1,416
  and both global epoch operations. Preserve the two original
  addends −4 and +4 for accesses to the global and its second
  field. Relax GOTTPOFF using the original register assignments.
* Identify the independent 189-byte epoch helper through those
  two operations and its internal.rs location. Locate the 57-byte
  release helper by the same location and cleanup slot. The
  intervening 24-byte Location between two independent references
  points to internal.rs line 398 column 57. Two disjoint consumers
  also agree on the folder cleanup helper. These layout associations
  are hypotheses selected on this binary.
* The [verifier](verify.py) checks GNU readelf intervals, Capstone
  operands, compiler fields, ELF location pointers and complete
  images. No final masks are applied. Shifting 64 fields by eight
  bytes changes 65 positions. Seven alternate helper or location
  choices fail with 17 changes. All 1,615 single-bit controls fail.

Only the seven full FDEs are credited. Concrete types, exact
upstream graph and whole-library equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-rayon-crossbeam-link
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
