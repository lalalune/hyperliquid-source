# RE-002 · Tokio current-thread dispatch with inline Notified cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only compiler outputs and static ELF data were read. No node or Rust probe ran.

## Result

Fourteen current-thread Handle::spawn wrappers match all
3,766 bytes. The original unlinked compiler sections matched
3,333. The [report](linked-comparison.json) records all call
paths, fields and control digests. The [linked image](linked-code.bin)
and [log](offline.log) cover the same fourteen complete FDEs.

## Method and limits

* The [probe](../RE-002-node115-tokio-paired-layouts-link/probe.rs)
  instantiates two futures using Tokio 1.53.1 and
  tikv-jemallocator 0.6.0. Both wrapper sections are identical.
  The [build](build.sh) uses sixteen codegen units, ThinLTO
  with an import budget of 125 and a cold call-site threshold
  of 75. Thresholds of 25 and 50 left the cleanup out of line
  and emitted 219-byte wrappers. These options reconstruct
  this layout without establishing the original build settings.
* Fourteen independent dispatchers establish the scheduler arms.
  Only the multi-thread arm supplies the starting constructor
  call. Each constructor in 0x2cd0b60..0x2cd3aa0 references
  one table with seven RELATIVE pointers to FDE starts.
  The schedule method at +8 distinguishes the two arms.
  Resolving the output callback at +24 through any five-byte
  jump identifies the unique current-thread counterpart.
  This supplies the held-out wrapper's call independently.
* The remaining seven fields require unanimous destinations
  among the thirteen other current-thread wrappers. Three
  operands in the inline cleanup must also agree with the
  out-of-line helper at 0x2aa40e0, identified by all fourteen
  [multi-thread wrappers](../RE-002-node115-tokio-multi-dispatch-link/).
  No current-thread wrapper supplies its own placements.
  LLVM suffixes are omitted only from relocation display
  names. All final comparisons are unmasked.
* The [verifier](verify.py) checks readelf frames, Capstone
  operands, dispatcher paths, callback pairing and the helper.
  Shifting each field by eight bytes changes 117 positions
  across 112 trials. Trying each of the other 27 constructors
  rejects 378 images with 733 changes. A single bit flipped at
  each of the 3,766 positions fails every time.

These fourteen wrappers complete this group of scheduler
pairs. The concrete future types, underlying application
callers and package-level equivalence remain open.

## Offline replay

Run at the repository root with a populated Cargo cache, Rust
1.95.0, GNU readelf, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. The locked Tokio and tikv-jemallocator 0.6.0 libraries
were built under two separate target directories for the
[blocking replay](../RE-002-node115-tokio-blocking-link/).
The commands below reconstruct them in clean directories.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-current-dispatch-link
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
