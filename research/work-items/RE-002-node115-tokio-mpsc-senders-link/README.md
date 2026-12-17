# RE-002 · Tokio MPSC queue sender layouts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only compiler outputs and static ELF data were read. No node or Rust probe ran.

## Result

Six more MPSC sender methods match 3,087 of 3,087 bytes.
Before linking, the corresponding sections matched 2,987.
The [comparison](linked-comparison.json) includes the raw
trials, [compiler sections](unlinked-code.bin), [linked images](linked-code.bin)
and [offline checks](offline.log). No bytes were masked.

## Evidence and limits

* Tokio 1.53.1 and Rust 1.95.0 produce four distinct
  `list::Tx::push` bodies from [push.rs](push.rs) and seven
  `chan::Tx::drop` bodies from [release.rs](release.rs). The
  latter build uses an LLVM inlining threshold of 340 to inline
  block lookup. Neither a particular threshold nor the concrete
  payload types are established for the original build.
* Compare each complete FDE against every candidate from its
  method family with the same relocation count. The six winners
  use four distinct push layouts and one shared release layout
  with 36 eight-byte words. Four trials had different lengths.
  Twelve other same-length bodies missed 254 bytes in total.
* Three previously checked [Tx::close methods](../RE-002-node115-tokio-mpsc-census-link/)
  at `0x581c180`, `0x581c340` and `0x581c500` agree on
  allocation and overflow references. Release methods use the
  corresponding block location observed in the distinct callers
  `0x14e2080` and `0x16f6460`. Two other census methods at
  `0x15fb550` and `0x15fb750` supply unwinding references.
* The compiler emits the same cleanup symbol for an isolated
  two-word frame and its inclusion after a two-word prefix.
  For each of the two push sites `0x581b0c0` and `0x581b2b0`,
  predict that direct call from the other site's landing pad.
  Thus each comparison excludes its own operand. This tests
  agreement between callers and leaves the shared callee at
  `0x57e37e0` outside the matched code. The probe's destructor
  models the call boundary only.
* Recompute every field as destination plus signed addend minus
  place. Shifting each field by eight failed 30 times with 31
  changed bytes. All 24 substitutions of another block source
  location failed with 71 changed bytes. Changing one bit at
  each byte position failed all 3,087 comparisons. Capstone
  verifies the operand boundaries and targets from the ELF.
  Candidate selection used this binary. No full crate or whole
  node match is implied.

## Offline replay

Run at the repository root with a populated Cargo cache, Rust
1.95.0, GNU readelf, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. The locked Tokio and tikv-jemallocator 0.6.0 libraries
were built under two separate target directories for the
[blocking replay](../RE-002-node115-tokio-blocking-link/).
The commands below reconstruct them in clean directories.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-mpsc-senders-link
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
