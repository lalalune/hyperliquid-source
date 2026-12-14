# RE-002 · Tokio MPSC list and oneshot closed-sender polling

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Eleven complete FDEs match all 5,014 bytes after placement.
The archived Rust sections matched 4,787. The [report](linked-comparison.json)
records all location candidates, source fields, operands and control
digests. The [image](linked-code.bin) and [offline log](offline.log)
cover the same eleven FDEs in ascending address order.

## Method and limits

* Reuse the original compiler sections for three Tx::find_block,
  three Tx::close, three Rx::pop and two oneshot poll_closed
  methods. The [Rust TLS](../RE-002-node115-rust-tls-runtime-census/),
  [Wave 6](../RE-002-node115-rust-vendor-wave6-census/),
  [Wave 7](../RE-002-node115-rust-vendor-wave7-census/)
  and [Wave 17](../RE-002-node115-concrete-crates-wave17-census/)
  inputs retain their original licenses and negative comparisons.
  No fresh Rust compilation is claimed. Missing symbol labels
  remain null.
* Find all five RELATIVE locations for sync/mpsc/block.rs
  line 361 column 36 and the five for list.rs line 416 column
  45. Five other functions reference one distinct block location
  each, in increasing address order. For each held-out queue
  method choose the closest of those five functions. Its rank
  selects the block or list record in that order. This is an
  observed linker layout hypothesis for this binary. Trying
  each of the other four locations rejects all 36 alternatives
  with 108 differing positions.
* Use the verified [builder](../RE-002-node115-tokio-builder-link/)
  at 0x5cf9600 to recover the signed thread-local offset. At
  each of the two GOTTPOFF loads replace the compiler's
  RIP-relative r14 load with the local-exec immediate form
  and write the signed offset. Other common operands require
  unanimous destinations from the other methods in that family,
  accounting for the optional copy in Rx::pop. Each method
  withholds its own FDE. Final comparisons have no masks.
* The [verifier](verify.py) checks readelf frames, RELATIVE
  entries, Capstone operands, the original sections and the
  independent builder reference. Moving each of 59 fields by
  eight bytes changes 60 positions. Flipping one bit at each
  of the 5,014 positions individually fails every time.

The denominator covers eleven archived methods. Other message
types, channels, exact upstream revisions and package-wide
equivalence are outside this result.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-mpsc-census-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-rust-tls-runtime-census \
      research/work-items/RE-002-node115-rust-vendor-wave7-census \
      research/work-items/RE-002-node115-rust-vendor-wave6-census \
      research/work-items/RE-002-node115-concrete-crates-wave17-census \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
