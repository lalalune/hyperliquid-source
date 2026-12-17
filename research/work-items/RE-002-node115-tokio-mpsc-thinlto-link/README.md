# RE-002 · Tokio MPSC ThinLTO list methods and prior slot checks

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Three Tx::close and two Rx::pop FDEs match all 2,306 bytes.
The archived compiler sections matched 2,241 bytes. The prior
partial placements matched 2,289. The [report](linked-comparison.json)
preserves every field, pointer candidate, control result and
predecessor digest. The [linked code](linked-code.bin) and
[offline log](offline.log) cover the same five FDEs.

## Method and limits

* Use unmodified compiler sections from [Wave 2](../RE-002-node115-thinlto-wave2-census/)
  and [Wave 3](../RE-002-node115-thinlto-wave3-census/).
  Keep their original licenses and unsuccessful comparisons.
  The [MPSC analysis](../RE-002-node115-tokio-mpsc-census-link/)
  identifies six other senders and receivers. Recheck their
  FDEs, take only the compiler offsets and field types, then
  use unanimous destinations among those peers for common
  operands. Account for the optional receiver copy field.
* Find all five Rust Location records for mpsc/list.rs line
  416 column 45 and all five for block.rs line 361 column 36.
  Four independent list references and four independent block
  references identify ranks one, two, three and five in the
  same order. The adjacent 485- and 443-byte methods between
  groups three and five use the remaining pair. The three
  methods near 0x5819f10 use the last group's references.
  This order is a hypothesis about this binary. Test each
  placement against all four alternatives. All twenty fail,
  with 60 changes. No field sources its own value. Final
  comparisons have no masks.
* Compute all placements before loading the
  [partial predecessors](../RE-002-node115-thinlto-external-slots-link/).
  Verify each predecessor's archived source, partition the
  compiler offsets into placed and remaining operands, then
  apply just the placed subset to the original image. All
  fourteen previously placed fields and all five full partial
  images agree. The record's `prior_sha256` holds the original
  digest and `previous` retains the later partial state.
* The [verifier](verify.py) checks readelf frames, RELATIVE
  entries, Capstone operands, every placement and the hash
  of each predecessor. Moving each of nineteen fields by eight
  bytes changes 21 positions. Flipping a single bit separately
  at each of 2,306 positions fails every time.

This comparison covers only five ThinLTO methods. No new
compilation, exact original task types or package-wide
equivalence is claimed.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-mpsc-thinlto-link
base=a33014b355f5db34786f6a688399d6d453874853
partial=9c18133a4cea5e38bed9a18712c083cf762587ac
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-thinlto-wave2-census \
      research/work-items/RE-002-node115-thinlto-wave3-census \
      | tar -x -C "$w"
    git archive "$partial" research/work-items/RE-002-node115-thinlto-external-slots-link \
      | tar -x -C "$w"
    git show "$partial:research/byte-windows.json" > "$w/previous.json"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
