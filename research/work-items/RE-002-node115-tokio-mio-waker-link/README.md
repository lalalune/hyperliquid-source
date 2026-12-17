# RE-002 · Mio Waker, sockets and Rust I/O error dispatch

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static parsing and offline compilation only.

## Result

Ten complete FDEs match all 2,192 bytes, up from 2,004 before
placement. Five Mio upgrades account for 1,232 bytes. Five new
Rust std I/O error dispatch intervals account for 960. The
[comparison](linked-comparison.json) retains original compiler
offsets, previous field checks and negative control hashes. See
the [image](linked-code.bin) and [replay log](offline.log).

* The [greeting build](../RE-012-node115-async-greeting/) emits
  the 192-byte [Error::kind section](unlinked-code.bin) and
  126 PC32 relocations to its own instructions. Search aligned
  read-only data for all 504 bytes of the predicted branch
  tables, then place both code references with the original
  addends −4 and +12. Nine pairs match. Four already exact
  pairs receive no credit. The [checker](verify.py) resolves
  all 1,134 branches to instruction starts.
* Use the [ThinLTO census](../RE-002-node115-thinlto-std-vendor-census/)
  and [prior placement](../RE-002-node115-thinlto-external-slots-link/)
  for Waker at 0x475aea0. Replaying its five previously bound
  fields reproduces the 205-of-221 prior image. The Mio compiler
  object also references Error::kind twice and the wake symbol
  itself at offset 151. The preceding Error::kind ends at the
  wake entry. Four cleanup calls share the adjacent 206-byte
  I/O drop. Substitute each other table, dispatch routine or
  neighboring drop individually as a control.
* Reuse the [vendor census](../RE-002-node115-vendor-census/)
  for accept, socket pair, connect and bind. Resolve imports from
  ELF dynamic symbols. Match the unique descriptor assertion and
  stream source path, line 707 column 61, for both Unix pair
  checks. The connect drop immediately precedes its caller after
  alignment. The older 239-byte [accept4 candidate](../RE-012-accept4-source-115/)
  remains a length failure against the 260-byte interval.
* No target operand in a measured body supplies a prediction.
  The disjoint table, helper and location choices are hypotheses
  tested on this binary. Shifting each field by eight fails 50
  times with 50 changed positions. All 101 alternatives fail
  with 342 changes. All 2,192 single-bit controls fail. No
  final masks are applied. These results do not identify
  unique dependency versions or a complete executable.

## Offline replay

Use the repository root with cached locked crates, Rust 1.95.0,
GNU readelf, pyelftools 0.33, Python 3.14 and Capstone 5.0.7.
Two saved compiler roots and a fresh greeting build gave the
same section bytes and comparison output. The LLVM suffix of
the Error::kind symbol is omitted from display.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-mio-waker-link
base=ff53c67b6ab5d5aa795b390ecdc403e94ff112d2
old=$(mktemp -d)
git show "$base:research/byte-windows.json" > "$old/windows.json"
git archive "$base" \
    research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
    research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json \
    research/work-items/RE-002-node115-thinlto-std-vendor-census/bodies.bin \
    research/work-items/RE-002-node115-thinlto-std-vendor-census/census.json \
    research/work-items/RE-002-node115-vendor-census/bodies.bin \
    research/work-items/RE-002-node115-vendor-census/census.json \
    research/work-items/RE-012-accept4-source-115/comparison/candidate-body.bin | tar -x -C "$old"
for rep in a b; do
    w=$(mktemp -d)
    CARGO_TARGET_DIR="$w" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
      --release --offline --locked -j1 \
      --manifest-path research/work-items/RE-012-node115-async-greeting/Cargo.toml \
      -- -Ccodegen-units=8
    python3 -B "$p/rebuild.py" --registry "$old/windows.json" --input-root "$old" --target-dir "$w/release/deps"
done
python3 -B "$p/verify.py" --registry "$old/windows.json" --input-root "$old"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
