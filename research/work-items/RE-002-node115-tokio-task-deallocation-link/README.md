# RE-002 · Tokio task deallocation and abort-handle release

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Eighteen raw task deallocators and eighteen abort-handle release
methods match 3,528 of 3,528 bytes. Their archived compiler bodies
matched 2,752 before placement. The [report](linked-comparison.json)
retains the 53 table records, all compiler offsets, hashes, predictions
and controls. The [image](linked-code.bin) and [offline log](offline.log)
follow ascending FDE order.

## Method and limits

* Withhold all 36 measured bodies. Reuse unmodified Tokio 1.53.1
  compiler sections and relocation lists from the
  [vtable census](../RE-002-i3929-tokio-rayon-vtable-census/).
  The original MIT terms, build inputs and earlier comparisons
  remain in effect. No fresh build is claimed.
* Treat each ELF RELATIVE slot pointing to one of the 68-byte
  deallocators as an anchor. Its +24 slot must identify a 128-byte
  abort-handle method. Require an independent +16 join cleanup
  witness and identical associations across repeated entries.
  The 53 anchors yield 18 pairs and 18 distinct witnesses.
* Use the last direct call before the first sdallocx call or tail
  jump in each join witness as that pair's cell cleanup. Looking
  only at calls incorrectly selected unwind on four pairs with
  tail jumps. The three disjoint abort-handle methods at 0x2b171b0,
  0x2b174b0 and 0x2b17630 agree on every shared allocation, panic
  and unwind destination. These layout rules are hypotheses
  selected on this binary.
* The [verifier](verify.py) checks readelf intervals, Capstone
  operands, every dispatch association, compiler fields and target
  images. No final masks are applied. Shifting each of 198 fields
  by eight bytes changes 208 positions. All 612 other cell cleanup
  choices fail with 1,733 changes. A separate bit flip at each
  byte fails in all 3,528 cases.

The 36 FDEs are the denominator. Concrete task types, exact upstream
graph and whole-library equivalence remain unproven.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-task-deallocation-link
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
