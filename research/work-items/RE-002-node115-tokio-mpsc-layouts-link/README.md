# RE-002 · Tokio MPSC sender block layouts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only compiler outputs and static ELF data were read. No node or Rust probe ran.

## Result

Five new Tx::find_block and four Tx::close methods match all
3,942 bytes. The selected compiler sections matched 3,814 before
placement. The [report](linked-comparison.json) includes every
one of the 99 trials, all compiler offsets, field predictions
and control hashes. The [unlinked sections](unlinked-code.bin),
[final images](linked-code.bin) and [offline log](offline.log)
are from the same replay.

## Method and limits

* Build the [probe](probe.rs) against locked Tokio 1.53.1 with
  eleven array payloads. A single codegen unit emits separate
  434-byte find_block sections. Sixteen units emit 443-byte
  close sections. No standalone find_block section appeared
  in that sixteen-unit build. The independent variable is the
  size of the array. Each u64 word adds 256 bytes to a block
  of 32 entries. The compiler allocator sizes include a further
  32 bytes of overhead.
* For each method use three same-family
  [archived peers](../RE-002-node115-tokio-mpsc-census-link/)
  outside the measured addresses. Require all four ELF field
  positions, relocation types and destinations to agree.
  Freeze those destinations before considering any of the
  measured FDEs. Display labels use section names where ELF
  section symbols lack names and omit terminal LLVM suffixes.
* Apply those predictions unchanged to all eleven candidates
  at each of nine addresses. Require a single full, unmasked
  match. The 90 alternatives differ at 1,940 byte positions in
  total. The [verifier](verify.py) checks readelf boundaries,
  Capstone operands, the unlinked hashes, allocation sizes,
  every candidate placement and all controls. Moving each
  field by eight bytes changes 36 positions across 36 trials.
  A single bit flipped at each of 3,942 positions fails every
  time.

The chosen payload sizes were explored using this binary.
A unique layout among these trials does not identify the
original Rust message types. Package versions, original
build options and other queue methods remain open.

## Offline replay

Run at the repository root with a populated Cargo cache, Rust
1.95.0, GNU readelf, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. The locked Tokio and tikv-jemallocator 0.6.0 libraries
were built under two separate target directories for the
[blocking replay](../RE-002-node115-tokio-blocking-link/).
The commands below reconstruct them in clean directories.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-mpsc-layouts-link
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
