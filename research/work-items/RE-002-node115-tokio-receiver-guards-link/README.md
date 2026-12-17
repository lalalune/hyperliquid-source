# RE-002 · Tokio receiver guards

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Two `ArcInner` drops and one receiver guard from the
[Tokio sender probes](../RE-002-node115-tokio-mpsc-senders-link/)
match [all 513 bytes](linked-code.bin) across three complete
FDEs without masks. The unlinked compiler sections matched
471 bytes. The [comparison](linked-comparison.json) and
[offline log](offline.log) retain each field prediction, all
[ten compiler candidates](guard-options.bin) and controls.

## Evidence and limits

* Predict the five-word queue pop using three direct calls in
  the separate receiver drop at `0x2cda0b0`. The two matched
  five-word bodies refer to the same pop symbol as the
  [earlier compiler build](../RE-002-node115-tokio-mpsc-receivers-link/).
* The parent at `0x2cd9a10` supplies three calls to the two-word
  pop and two calls to its payload cleanup. The probe uses a
  two-word frame and an out-of-line destructor to model that
  boundary. It does not establish the original payload type.
* Link both pop templates independently to check block sizes
  0x220 and 0x520. Every other target comes from a pair of
  disjoint references to deallocation or unwinding routines.
  All predicted destinations exclude these three measured FDEs.
* Try all same-size compiler candidates of the selected family.
  Seven alternatives differ by 26 bytes in total. Every shift
  of eight bytes fails across 12 fields with 14 mismatches.
  Swapping the pop destination four times changes nine bytes.
  One bit flipped at each byte position fails 513 comparisons.
  No full crate or original build configuration is claimed.

## Offline replay

Run at the repository root with GNU readelf, Python 3.14,
Capstone 5.0.7, pyelftools 0.33, Rust 1.95.0 and a populated
Cargo cache. Each replay uses independent build directories
from the sender probe. The commands reconstruct these inputs.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-receiver-guards-link
probe=research/work-items/RE-002-node115-tokio-mpsc-senders-link
for rep in a b; do
    w=$(mktemp -d)
    CARGO_TARGET_DIR="$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
      cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-blocking/Cargo.toml
    CARGO_TARGET_DIR="$w/allocator" cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$probe/build.sh" "$w/tokio/release/deps" "$w/allocator/release/deps" "$w/probe"
    python3 -B "$p/rebuild.py" --target-dir "$w/probe"
    python3 -B "$p/verify.py"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
