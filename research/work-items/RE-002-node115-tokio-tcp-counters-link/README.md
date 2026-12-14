# RE-002 · TCP counter collection and mutex initialization

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Three complete transport FDEs match all 859 bytes after placement.
The original [RE-012 sections](../RE-012-node115-tcp-stream-polls/)
matched 785. The [report](linked-comparison.json) retains original
offsets and hashes, the 37 data candidates and all field controls.
The [image](linked-code.bin) and [offline log](offline.log) follow
ascending FDE order.

## Method and limits

* Withhold all three measured bodies. Reuse unchanged archived
  compiler sections and field lists. Prior binding operands are
  unused. No new compilation is claimed. Original licenses and
  earlier negative results remain in effect.
* In the vector collector, identify the traffic calculation by
  matching the complete unlinked RE-012 helper against same-length
  FDEs after clearing only that helper's compiler fields. Exactly
  one candidate survives. Three other collectors agree on reserve
  and error destinations. Separate bodies agree on allocation,
  deallocation and unwind. No helper body receives credit here.
* The two mutex constructors each use an empty table initialized
  with a pointer to sixteen 0xff bytes and three zero words.
  Search RELATIVE slots in .data.rel.ro for this shape. Record the
  first following FDE reference in the next sixteen words. Among
  37 candidates predict the one whose associated text address
  follows the constructor most closely. Apply both original
  addends, −4 and +12, to the selected base.
* A disjoint constructor at 0x4784130 supplies the thread-pointer
  displacement −1,104 and four consistent initialization calls.
  Relax both original GOTTPOFF fields, one load to an immediate
  move and one addition to an effective address calculation.
  Empty table ordering and the initialization roles are hypotheses
  selected on this binary.
* The [verifier](verify.py) checks GNU readelf extents, Capstone
  operands, compiler fields, ELF table records and complete images.
  No final masks are applied. Shifting each field by eight bytes
  produces 18 changed positions. All 144 other table placements
  fail with 410 changes. All 859 single-bit controls fail.

Concrete map types, exact upstream graph and whole-library
equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tcp-counters-link
base=5f3a620aa8837ece9d30030025775b801a8d5a7a
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/work-items/RE-012-node115-tcp-stream-polls \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
