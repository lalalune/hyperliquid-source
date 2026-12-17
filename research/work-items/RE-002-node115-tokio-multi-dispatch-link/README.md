# RE-002 · Tokio multi-thread task binding and Notified cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only compiler outputs and static ELF data were read. No node or Rust probe ran.

## Result

Fourteen new multi-thread bind_new_task methods and the existing
Notified cleanup at 0x2aa40e0 match all 3,244 bytes. The unlinked
sections matched 2,911. The [comparison](linked-comparison.json)
lists the constructor pairs, all operands, raw digests and control
results. The [image](linked-code.bin) and [log](offline.log) cover
the same fifteen FDEs in ascending address order.

## Method and limits

* Instantiate the two [payloads](../RE-002-node115-tokio-paired-layouts-link/probe.rs)
  using Tokio 1.53.1. With sixteen codegen units the wrappers
  were 239 bytes. Using ten with a ThinLTO import budget of
  125 gives two identical 227-byte sections and a 66-byte
  cleanup. Compiler options were selected from observations
  on this binary. No probe body was edited.
* Fourteen separate dispatchers identify wrapper pairs.
  Each current-thread arm calls a constructor in
  0x2cd0b60..0x2cd3aa0. Read the RIP-relative task table and
  require seven RELATIVE pointers to complete FDE starts.
  The schedule method at +8 selects a scheduler. The output
  callback at +24, after resolving a possible five-byte jump,
  uniquely pairs the current-thread constructor with its
  multi-thread counterpart. That supplies the new wrapper's
  call without observing that wrapper. The remaining five
  fields must agree across the thirteen other wrappers.
* The 66-byte compiler method for Option of Notified has exactly
  the same raw digest as the [earlier Once candidate](../RE-002-node115-vendor-overflow-census/)
  in node115-ovf-vendor-2aa40e0. The original source type remains
  ambiguous. All fourteen current-thread wrappers independently
  inline its panic block. Require an identical instruction
  sequence after clearing the three external displacements
  for this auxiliary check. Those destinations must agree
  across all fourteen copies. Final comparisons have no masks.
* The [independent verifier](verify.py) checks readelf frames,
  Capstone operands, tables, pairs and the original cleanup
  digest. Moving each of 87 fields by eight bytes changes
  88 positions. Trying each of the other 27 constructors
  in every wrapper rejects 378 images with 731 changes.
  A bit flipped separately at each of the 3,244 positions
  fails every time. LLVM suffixes are omitted only from
  the relocation and helper display names.

These results cover fifteen FDEs. The current-thread wrappers,
exact task types, original compiler options and package-level
equivalence are outside this claim.

## Offline replay

Run at the repository root with a populated Cargo cache, Rust
1.95.0, GNU readelf, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. The locked Tokio and tikv-jemallocator 0.6.0 libraries
were built under two separate target directories for the
[blocking replay](../RE-002-node115-tokio-blocking-link/).
The commands below reconstruct them in clean directories.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-multi-dispatch-link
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
