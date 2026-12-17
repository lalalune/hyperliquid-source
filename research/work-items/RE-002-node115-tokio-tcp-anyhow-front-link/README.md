# RE-002 · TCP anyhow front cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

One complete 72-byte transport FDE at 0x4ece0b0 matches after
placement. The [report](linked-comparison.json) keeps the original
source offsets, digests, lengths, record pointers and IDs for both
prior negative candidates. The [image](linked-code.bin) contains
only the matched front cleanup. See the [offline log](offline.log).

## Method and limits

* Reuse the unchanged [RE-012 compiler archive](../RE-012-node115-tcp-stream-polls/).
  The previous 66-byte object_drop_front body was six bytes short.
  Record 31 supplies an alternative full 72-byte compiler section
  with the same object symbol. It matches 57 bytes before placement.
  Retain the old 66-byte attempt as a length mismatch. No new build
  is claimed. The upstream terms and all prior results still apply.
* Omit both measured bodies and all prior binding operands.
  The [boxed ErrorImpl helper](../RE-002-node115-tokio-tcp-anyhow-link/)
  at 0x4e51f40 supplies the local LazyLock release and unwind.
  Cross-check unwind with a separate constructor and sdallocx with
  two disjoint releases. The [verifier](verify.py) checks readelf
  extents, Capstone operands and all original fields without masks.
  Four destination shifts fail with four changes. The other
  family's LazyLock release changes four positions and all 72
  single-bit controls fail.
* Retain the prior 95-byte object_drop candidate for 0x4ecdcc0 as
  a length mismatch. Record 27 supplies a 101-byte alternative.
  It matches 99 of 101 bytes after all seven placements. Its
  register loads differ from the target address calculations at
  offsets 23 and 58. No credit is assigned. The report retains
  that complete failed image as well.

The matching denominator is one FDE. The neighboring object_drop,
exact upstream graph and whole-library equivalence remain open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tcp-anyhow-front-link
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
