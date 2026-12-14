# RE-002 · Tokio and futures-channel guards

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

All five Wave 20 cleanup FDEs match [759 bytes](linked-code.bin)
with no masks. The original compiler sections matched 680 bytes.
The previous partial placements improved this to 696 bytes.
The [report](linked-comparison.json) preserves the three states
and the [offline checks](offline.log) cover all five.

## Method and scope

* The two disjoint Tokio channel callers at `0x2cda700` and
  `0x2cda240` both invoke receiver guards before unwinding.
  The first repeats one pop twice. The second repeats another
  pop three times and the same payload cleanup twice. Use the
  resulting destinations to link the calls in two `ArcInner`
  drops and their guards. The deallocation, guard cleanup,
  unwinding and panic fields have at least two witnesses
  outside all five measured windows.
* The futures-channel `BoundedInner` destructor has two
  separate callers of the same runtime helpers at `0x1713d70`
  and `0x29e26c0`. Both reproduce the archived unlinked
  body after clearing the six compiler operands and agree on
  all destinations.
* For `0x2c94570` and `0x2c94d60`, compare against the
  [prior placements](../RE-002-node115-collections-peer-relocations/).
  Rebuild the previous four fields independently from the new
  predictions and verify the exact stored images. The equal
  byte counts at that step are 190/197 and 128/138. Reproduce
  both old rejected trials including the mismatch offsets.
  Only the five previously unplaced references change on
  completing these two methods.
* Verify every instruction operand and FDE. All 21 individual
  shifts of eight bytes fail with 24 differences. All 14 other
  choices of pop or cleanup destination fail with 45. Changing
  one bit at every byte position separately fails all 759
  comparisons. The layout observations apply to these complete
  FDEs only. Original build settings and crate versions remain
  unresolved.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-channel-guards-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-001-node115-wave20-unattributed-a-census \
      | tar -x -C "$w"
    git archive c7a7abd442ff3533f96acd5af19f47e340e5b8ae \
      research/work-items/RE-002-node115-collections-peer-relocations \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Registration replay

The Wave 20 verifier at 92dfd7b14 rejected the nine channel placements
with `registered Wave-20 windows differ from the merge plan`. Its plan did
not include either channel packet. The replay now checks both pairs of
file digests, the four cleanup bodies (685 bytes) and the five guards
(759 bytes). For both guards with earlier peer placements, it checks
the intermediate hash before retaining the entire predecessor. The
six TLS entries in the cleanup report are outside Wave 20.
