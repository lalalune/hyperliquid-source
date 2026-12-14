# RE-002 · Tokio current-thread spawn dispatch

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only compiler outputs and static ELF data were read. No node or Rust probe ran.

## Result

All six current-thread Handle::spawn wrappers match exactly after
placement. The unlinked Rust sections matched 1,194 of 1,314 bytes.
The [report](linked-comparison.json) gives every field, dispatcher,
constructor and control digest. The [log](offline.log) and
[packed image](linked-code.bin) follow increasing addresses.

## Method and limits

* The two [payloads](../RE-002-node115-tokio-sized-bind-link/probe.rs)
  each emit the same 219-byte wrapper. The ELF fields have the
  same offsets and types. Tokio 1.53.1 and tikv-jemallocator 0.6.0
  are unchanged. The [build](build.sh) uses 16 codegen units
  and a ThinLTO import budget of 125. The default setting emitted
  279-byte wrappers with two separate construction calls.
  The import budget is a reproduction parameter. The original
  build options and generic arguments remain unknown.
* Six dispatchers independently identify six multi-thread and
  six current-thread wrapper starts. Only the multi-thread
  wrapper supplies a constructor call. Scan the twelve constructor
  FDEs in 0x5964d40..0x59660c0 for RIP-relative table references.
  Require seven RELATIVE pointers to FDE starts per table.
  The schedule method at +8 selects the scheduler. The callback
  at +24, after following a possible five-byte jump, pairs each
  multi-thread constructor with one current-thread constructor.
  This gives the new constructor call without reading the
  current-thread wrapper under comparison.
* Each of the other five fields requires unanimous destinations
  from the five other wrappers. All six fields are computed
  separately for each wrapper. No measured bytes are masked.
  Only relocation label display omits LLVM suffixes.
* The [verifier](verify.py) validates readelf frames, RELATIVE
  entries, instruction boundaries, paired callbacks and the raw
  compiler digest after clearing the linked ELF fields. Shifting
  all 36 fields separately by eight bytes changes 38 positions.
  Trying all eleven other constructors in each wrapper rejects
  66 images with 132 changes. A bit flipped at each of 1,314
  positions fails every time.

The denominator covers six wrappers only. It establishes neither
the concrete captured payloads nor package-level equivalence.

## Offline replay

Run at the repository root with a populated Cargo cache, Rust
1.95.0, GNU readelf, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. The locked Tokio and tikv-jemallocator 0.6.0 libraries
were built under two separate target directories for the
[blocking replay](../RE-002-node115-tokio-blocking-link/).
The commands below reconstruct them in clean directories.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-spawn-dispatch-link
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
