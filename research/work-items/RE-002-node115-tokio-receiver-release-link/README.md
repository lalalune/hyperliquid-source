# RE-002 · Tokio receiver release

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Six receiver destructors match [2,130 bytes](linked-code.bin)
across six complete FDEs with zero masks. Five previously
unlinked candidates improve from 1,596 to 1,737 bytes and one
new 393-byte body improves from 357 to 393 bytes. The
[comparison](linked-comparison.json) retains all 50 relocation
fields, [compiler options](release-options.bin), caller paths,
negative controls and [offline results](offline.log).

## Evidence

* Each 80-byte caller calls one receiver destructor. Its normal
  and unwind paths use the same GOT release slot. The RELATIVE
  entry identifies another complete function that calls a
  specific `Rx::pop` specialization.
* Link the [receiver templates](../RE-002-node115-tokio-mpsc-receivers-link/)
  compiled with 16 codegen units at that pop address. Require
  one exact result. Look up the same symbol and allocation
  size in the one-unit compilation and verify that complete
  pop at its local address. This distinguishes even the layouts
  sharing a block size.
* Search all 40–240 byte executable FDEs for a direct call to
  that local pop and a RIP-relative cleanup call or jump to
  the slot agreed upon by two independent receiver methods.
  Each local pop has one matching guard in this search. The
  size bound is a hypothesis used for helper selection. The
  six measured intervals are all longer and excluded from
  these predictions. Each remaining runtime operand uses
  unanimous references from two outside FDEs.
* The five prior sections and their relocations come from
  vendor Waves 5 and 7. The [release probe](../RE-002-node115-tokio-mpsc-senders-link/release.rs)
  gives three 393-byte compiler sections. One matches in full.
  After placement, the other layouts differ in 6 and 62 bytes.
  All 50 field shifts by eight bytes fail with 51 differences.
  Replacing one local pop or guard by another rejects 105
  choices with 265 differences. Flipping one bit at every byte
  fails in 2,130 separate comparisons.

These results establish the six intervals only. The original
payload identities, compiler switches and whole-crate matches
remain unresolved.

## Offline replay

Run at the repository root with GNU readelf, Python 3.14,
Capstone 5.0.7, pyelftools 0.33, Rust 1.95.0 and a populated
Cargo cache. Each replay uses independent build directories
from the sender probe. The commands reconstruct these inputs.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-receiver-release-link
probe=research/work-items/RE-002-node115-tokio-mpsc-senders-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-rust-vendor-wave5-census \
      research/work-items/RE-002-node115-rust-vendor-wave7-census \
      | tar -x -C "$w"
    CARGO_TARGET_DIR="$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
      cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-blocking/Cargo.toml
    CARGO_TARGET_DIR="$w/allocator" cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$probe/build.sh" "$w/tokio/release/deps" "$w/allocator/release/deps" "$w/probe"
    python3 -B "$p/rebuild.py" --input-root "$w" --target-dir "$w/probe"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
