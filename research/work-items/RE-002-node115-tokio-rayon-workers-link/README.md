# RE-002 · Rayon registry workers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Fifteen complete FDEs match all 3,069 bytes, up from 2,687 before
placement. The worker forms span 189 and 215 bytes. The
[report](linked-comparison.json) retains source offsets and
digests, predictions and all control hashes. The [image](linked-code.bin)
and [offline log](offline.log) follow ascending FDE order.

## Method and limits

* Withhold every measured body. Reuse unchanged compiler sections
  and field lists from the [Tokio and Rayon census](../RE-002-i3929-tokio-rayon-vtable-census/).
  Its licenses, build inputs and earlier comparisons remain in
  effect. No fresh build is claimed.
* A consumer identifies its worker by calling it. Match that
  consumer against three independent lists sorted by address.
  The direct join calls the consumer back. Each of two wrappers
  references a distinct job whose own call reaches a second join
  calling the consumer. Require agreement on the second join and
  a one-to-one pairing in each role. Disassembly confirms all
  three paths, including unique direct calls from second joins.
* The separate workers at 0x3b914c0 and 0x59edd40 supply shared
  registry and error operands. Use the first worker’s thread
  offset and relax the original GOTTPOFF load into the same
  register. Candidate lists and roles are hypotheses selected
  on this binary. Neighboring job and join replays can rely on
  workers in this set. Those constraints are reciprocal. Each
  replay takes only disjoint original bytes as evidence.
* The [verifier](verify.py) checks GNU readelf intervals, Capstone
  operands, compiler fields and complete images. No final masks
  are applied. Shifting 90 fields by eight bytes changes 92
  positions. All 630 other same-role choices fail with 1,922
  changes. All 3,069 single-bit controls fail.

Only these fifteen full FDEs are credited. Concrete types, exact
upstream graph and whole-library equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-rayon-workers-link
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
