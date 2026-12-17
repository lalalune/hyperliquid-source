# RE-002 · Tokio IO deregistration and PollEvented cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Five Handle::deregister_source and six PollEvented::drop methods
match all 2,837 bytes. The unlinked sections matched 2,287.
The [report](linked-comparison.json) contains the two complete
helper pools, all field placements and every control digest.
The [image](linked-code.bin) and [offline log](offline.log)
follow ascending FDE addresses.

## Method and limits

* Reuse unmodified compiler sections from
  [Rust TLS](../RE-002-node115-rust-tls-runtime-census/) and
  [Wave 6](../RE-002-node115-rust-vendor-wave6-census/).
  Their original licenses, source candidates and negative
  comparisons remain unchanged. Missing symbol labels stay
  null. No fresh Rust compilation is claimed.
* Identify 76 named 206-byte and 32 named 209-byte
  std::io::Error drop helpers in the archived registry.
  For each length require a common instruction shape. Search
  all complete FDEs of that length, clearing only external
  branch and RIP-relative operands for this helper search.
  This yields 77 and 34 candidates respectively. No helper
  FDE is credited by this comparison.
* Withhold each entire measured method. Its other same-length
  peers determine which of the two error helper shapes to use.
  Predict the closest preceding candidate of that shape.
  For the PollEvented deregistration call predict the nearest
  of the five separate Handle methods in either direction.
  Every other compiler field requires a unanimous destination
  across the rest of the method family. The address ordering
  rules are layout hypotheses selected on this binary.
* The [verifier](verify.py) checks GNU readelf frames, Capstone
  operands, every helper shape, source field and target image.
  Final comparisons have no masks. Moving each of 143 fields
  by eight bytes changes 146 positions. Trying every other
  compatible error helper and deregistration method rejects
  602 alternatives with 2,292 differences. Flipping one bit
  separately at every byte fails in all 2,837 cases.

The denominator is eleven complete FDEs. The precise upstream
versions, concrete event sources and whole-library equivalence
remain unproven.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-io-release-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-rust-tls-runtime-census \
      research/work-items/RE-002-node115-rust-vendor-wave6-census \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
