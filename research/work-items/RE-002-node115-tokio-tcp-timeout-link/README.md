# RE-002 · TCP read timeout and thread-local cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Two complete transport FDEs match all 568 bytes after placement.
The [archived candidates](../RE-012-node115-tcp-stream-polls/)
matched 477 before placement. The [report](linked-comparison.json)
keeps those source offsets, digests, all 22 field predictions and
control hashes. The [image](linked-code.bin) and [offline log](offline.log)
use ascending FDE order.

## Method and limits

* Withhold both measured bodies and ignore prior binding operands.
  Retain the unchanged RE-012 compiler output, field lists, terms
  and negative results. No new Rust compilation is claimed.
* Use the [Tokio CONTEXT initializer](../RE-002-node115-tokio-context-link/)
  and PT_TLS geometry to derive −4,400 from offset 80. Verify the
  same displacement in three disjoint polling methods. Relax the
  GOTTPOFF load into a signed immediate for r15, preserving the
  compiler's register choice. Three disjoint pollers also agree on
  the thread-local destructor and registration slot. Two of them
  independently supply the timeout poll_delay slot.
* Scan all aligned .rodata i32 words for an array of four signed
  table-relative offsets. Exactly one array has four distinct
  destinations at instruction boundaries in the unlinked timeout
  poll. Its states are at offsets 116, 439, 426 and 176. The
  independent 0x2b780d0 poll supplies the inner read, early EOF,
  panic, source location and unwind references.
* In the destructor, disjoint thread-local and Registration cleanup
  agree on both scheduler drops. Eight 37-byte guards start their
  diagnostic setup with a direct reference to the thread-local
  drop failure message. Predict the nearest preceding guard.
  The guard layout, inner panic location and four-state dispatch
  are hypotheses selected on this binary.
* The [verifier](verify.py) checks readelf extents, Capstone
  operands, original fields and the complete images with no masks.
  Shifting each field by eight bytes changes 22 positions in total.
  The seven other guards, another destructor, the neighboring
  dispatch and two outer panic locations all fail with 35 changed
  positions. Every one of 568 separate single-bit controls fails.

Only these two compiler sections are credited. The Stream type,
callee equivalence and the complete library remain unproven.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tcp-timeout-link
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
