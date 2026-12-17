# RE-002 · Tokio MPSC queue receiver layouts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only compiler outputs and static ELF data were read. No node or Rust probe ran.

## Result

Twenty new Rx::pop methods and two earlier RE-012 candidates
match all 10,125 bytes. The unlinked compiler sections matched
9,878. The [comparison](linked-comparison.json) records every
trial and control, with separate [compiler sections](unlinked-code.bin),
[linked images](linked-code.bin) and [offline checks](offline.log).

## Method and limits

* The [probe](probe.rs) uses fifteen message layouts, including
  plain arrays, float and integer words, NonZero values, an
  elapsed duration, and Vec payloads with spare discriminants.
  A single codegen unit emits the first group of receiver
  sections. Sixteen units emit the second. Ordinary u64 arrays
  alone did not reproduce these ranges. For example, two
  one-word variants used a scalar floating-point move. The
  independent variable here is code generation for payload
  layout. A matching layout does not establish the original
  message type.
* Predict the deallocation, optional copy and panic references
  from the three [archived receivers](../RE-002-node115-tokio-mpsc-census-link/)
  outside the measured ranges. Read two separate mpsc/block.rs
  references at 0x2ccf750 and 0x581a2d0. Their ranks among the
  five RELATIVE locations select the corresponding mpsc/list.rs
  records. The [verifier](verify.py) checks readelf pointers,
  source path suffixes, line and column numbers and Capstone
  operands. No measured FDE supplies its own fields.
* Apply the fixed placements to fifteen compiler sections for
  each of twenty-two addresses. Of 330 trials, 303 have the
  wrong length, five more have the same length but differ at
  461 positions in total, and each method has a unique full
  unmasked match. The report stores signed length differences
  and common-prefix byte difference counts separately. Moving
  each of 71 fields by eight bytes changes 74 positions.
  Trying all four other locations rejects 88 alternatives
  with 264 changes. A bit flipped separately at each of the
  10,125 positions fails every time.
* The [RE-012 channel candidates](../RE-012-node115-channels/)
  at 0x2ccf230 and 0x58193b0 have the same unlinked bytes and
  field profiles as the fresh probe. Keep both transport IDs.
  The twenty new methods are dependency-only foundation FDEs.
  Display names use ELF section names where symbols have no
  names and omit terminal LLVM suffixes.

The layouts were explored on this binary. No whole-package
match, original compiler flags or concrete task type is claimed.

## Offline replay

Run at the repository root with a populated Cargo cache, Rust
1.95.0, GNU readelf, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. The locked Tokio and tikv-jemallocator 0.6.0 libraries
were built under two separate target directories for the
[blocking replay](../RE-002-node115-tokio-blocking-link/).
The commands below reconstruct them in clean directories.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-mpsc-receivers-link
for rep in a b; do
    w=$(mktemp -d)
    CARGO_TARGET_DIR="$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
      cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-blocking/Cargo.toml
    CARGO_TARGET_DIR="$w/allocator" cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$p/build.sh" "$w/tokio/release/deps" "$w/allocator/release/deps" "$w/probe"
    python3 -B "$p/rebuild.py" --target-dir "$w/probe"
done
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
