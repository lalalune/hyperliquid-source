# RE-002 · TCP anyhow error placement

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Seventeen complete transport FDEs match all 1,079 bytes after
placement. The [archived candidates](../RE-012-node115-tcp-stream-polls/)
matched 868. The [report](linked-comparison.json) records the original
offsets and digests, candidate tables and 53 field placements. The
[image](linked-code.bin) and [offline log](offline.log) use ascending
FDE order.

## Method and limits

* Hold out all 17 measured bodies. Retain the unchanged RE-012
  compiler output, field lists, terms and negative results. The old
  binding operands are unused. No new Rust compilation is claimed.
* For each of the three error families, locate the six-entry anyhow
  dispatch table by the FDE starts of its reference, boxing,
  downcast and no-backtrace methods. Require ELF RELATIVE entries.
  Inspect the preceding 2 KiB for eight-aligned Rust trait tables
  with payload sizes 8 or 64, the same drop method as their preceding
  supertrait table and a back-reference to it. Fourteen candidates
  survive across the three families.
* For each size-8 candidate read its separate 14-byte TypeId
  helper. Only one constant address occurs in all three sets and
  its 16-byte value occurs once in the target. For each size-64
  candidate decode its drop method. Exactly one in each family
  reaches the selected size-8 drop twice, on ordinary and unwind
  paths. This determines both trait tables and both drop methods.
* Map each From method to the closest of the three constructors.
  Use the matching dispatch table in the constructor. Disjoint
  functions supply backtrace capture, allocation, deallocation,
  cleanup and unwind sites. The caller grouping and proximity rules
  are hypotheses selected on this binary.
* The [verifier](verify.py) checks readelf FDEs, the table graph,
  Capstone operands and compiler fields. Capstone 5.0.7 reports
  displacement width 2 for the RIP-relative pcmpeqb instructions.
  Confirm their opcode, length and full signed disp32 independently.
  Comparisons have zero masks. Shifting each of 53 fields by eight
  bytes changes 54 positions in total. All 36 alternate family
  placements fail with 117 changes. Every one of 1,079 single-bit
  controls fails.

The denominator includes three sets of five matching methods and
the 0x477aa10 and 0x477ab20 drop methods. The other drop methods,
precise upstream graph and whole-library equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tcp-anyhow-link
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
