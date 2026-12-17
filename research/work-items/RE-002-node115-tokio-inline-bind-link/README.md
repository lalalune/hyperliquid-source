# RE-002 · Tokio binding and inlined current-thread task creation

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only compiler outputs and static ELF data were read. No node or Rust probe ran.

## Result

Five new FDEs match all 2,868 bytes after placement.
The unlinked compiler sections matched 2,612 bytes.
The [report](linked-comparison.json) records each ELF field,
dispatcher, table, helper and control digest. The [log](offline.log)
and [packed image](linked-code.bin) follow increasing addresses.

## Method and limits

* The [probe](probe.rs) uses Tokio 1.53.1 with four futures.
  Their payloads contain 14, 19, 43 or 63 u64 values and have
  explicit destructors. Four codegen units and ThinLTO reproduce
  the inlining in these ranges. Sixteen units with a 125-instruction
  import budget produced short 219-byte wrappers instead of the
  measured inline methods. No generated instructions are changed.
* One multi-thread bind and one current-thread spawn method
  have lengths 487 and 671. Each has just one compiler candidate
  at that length. The 112-byte case uses inline vector moves.
  For the three 570-byte methods, select the compiler section
  from the paired multi-thread bind's copy count of 0x98, 0x158
  or 0x1f8. These counts come from archived unlinked sections.
  No measured method supplies its own operands.
* The [binding analysis](../RE-002-node115-tokio-owned-link/)
  establishes constructor pairs from separate dispatchers.
  For each held-out method its seven same-scheduler siblings
  reference seven of the eight task tables. Require the remaining
  table to share its output callback with the opposite arm.
  The cleanup helper must agree with the opposite arm's helper
  in all instructions and destinations except for one Arc release
  slot. The auxiliary shape check clears external branch and
  RIP-relative memory displacements. Shared fields require
  unanimous agreement among the other archived compiler peers.
  LLVM suffixes are omitted only from symbol display names.
  The final comparisons are unmasked.
* The [verifier](verify.py) checks readelf, Capstone, the 28
  task tables, disjoint callback witnesses and every field.
  Shifting all 64 fields separately by eight bytes changes 65
  positions. All 40 alternate tables or opposite cleanups
  fail with 78 changed positions. Trying the other two payload
  lengths for all three equal-length methods rejects six
  images with 128 changes. A bit flipped separately at each
  position fails in all 2,868 cases.

These five methods complete the two direct groups of eight
constructors alongside the eleven previously matched methods.
The concrete futures, original build options and package-wide
equivalence remain unproven. Layouts and compiler options were
selected using observations from this binary.

## Offline replay

Run at the repository root with a populated Cargo cache, Rust
1.95.0, GNU readelf, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. The locked Tokio and tikv-jemallocator 0.6.0 libraries
were built under two separate target directories for the
[blocking replay](../RE-002-node115-tokio-blocking-link/).
The commands below reconstruct them in clean directories.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-inline-bind-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-concrete-crates-wave17-census \
      research/work-items/RE-002-node115-rust-vendor-wave6-census \
      research/work-items/RE-002-node115-wave20-vendored-deps-census \
      | tar -x -C "$w"
    CARGO_TARGET_DIR="$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
      cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-blocking/Cargo.toml
    CARGO_TARGET_DIR="$w/allocator" cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$p/build.sh" "$w/tokio/release/deps" "$w/allocator/release/deps" "$w/probe"
    python3 -B "$p/rebuild.py" --input-root "$w" --target-dir "$w/probe"
done
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
