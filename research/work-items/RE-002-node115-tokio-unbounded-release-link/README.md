# RE-002 · Tokio unbounded release

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Four complete FDEs match [all 1,028 bytes](linked-code.bin)
without masks. Before placement the unlinked compiler sections
matched 929 bytes. The [report](linked-comparison.json) includes
all ten [compiler candidates](guard-options.bin), six rejected
layouts and the field predictions. See the [offline checks](offline.log).

## Evidence and limits

* The [probe](probe.rs) instantiates public unbounded Tokio
  channels with varied payloads. A separate [owner crate](owner.rs)
  exports a release function for an Arc-owned buffer. Its
  inclusion gives a cross-crate release call. These source
  choices test the observed layouts without inferring the
  application's concrete types.
* Two direct calls from the receiver poll at `0x2ced6b0`
  predict the one-word pop. The two-word pop and payload
  destructor occur together in `0x2c8fe60`. Another two
  references from `0x2c91b60` confirm the payload destructor.
  Verify the two complete [pop methods](../RE-002-node115-tokio-mpsc-receivers-link/)
  with their original templates. The Arc slow release slot
  comes from three independent calls outside the measured
  bodies. Other library and unwind fields each have two
  disjoint witnesses.
* For the receiver at `0x2cd9a10`, search the 134-byte FDEs
  for a guard with two calls to the two-word pop followed
  by one to the same payload destructor and a final reference
  to the shared cleanup slot. Exactly one matches. The guard
  at `0x2c93510` is compared separately using the outside
  references above. No field uses its own comparison window.
* Link every same-size candidate in each selected method
  family. The six rejected layouts differ in 153 bytes
  collectively. All 26 field shifts by eight bytes fail with
  28 differences and all eight alternative pops fail with
  16. Flipping a bit at each byte fails 1,028 comparisons.
  No complete crate, original compiler configuration or
  higher-level payload semantics are claimed.

## Offline replay

Run at the repository root with GNU readelf, Python 3.14,
Capstone 5.0.7, pyelftools 0.33, Rust 1.95.0 and a populated
Cargo cache. Each replay uses independent build directories
for this unbounded probe. The commands reconstruct these inputs.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-unbounded-release-link
for rep in a b; do
    w=$(mktemp -d)
    CARGO_TARGET_DIR="$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
      cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-blocking/Cargo.toml
    CARGO_TARGET_DIR="$w/allocator" cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$p/build.sh" "$w/tokio/release/deps" "$w/allocator/release/deps" "$w/probe"
    python3 -B "$p/rebuild.py" --target-dir "$w/probe"
    python3 -B "$p/verify.py"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
