# RE-002 · Tokio OwnedTasks::bind for two larger payloads

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only compiler outputs and static ELF data were read. No node or Rust probe ran.

## Result

Four additional OwnedTasks::bind FDEs match all 1,700 bytes.
The unlinked compiler sections matched 1,576. The
[report](linked-comparison.json) records every field, complete
helper predictions, alternate layout trials and control digests.
The [log](offline.log) and [packed image](linked-code.bin) cover
the same four ranges in ascending address order.

## Method and limits

* The [probe](probe.rs) instantiates Tokio 1.53.1 spawn using
  two independently authored futures, one holding 574 u64
  values and the other 661. Each has a destructor. These layouts
  model the observed copy counts 0x11f0 and 0x14a8 in paired
  constructors. The compiler emitted four 425-byte methods.
  No probe bytes were edited. LLVM suffixes are omitted only
  from relocation symbol display names.
* Select the compiler section separately for each held-out
  method. The four archived peers in the same scheduler family
  agree on the offset loaded through rdx (0x210 or 0x220).
  The opposite arm supplies the copy count independently of
  the measured method. Each distinct combination selects one
  section. The [original binding analysis](../RE-002-node115-tokio-owned-link/)
  and the pinned [Wave 20](../RE-002-node115-wave20-vendored-deps-census/)
  sections establish the family, ELF field profiles and other
  dispatch paths. No measured field supplies its own value.
* For each scheduler family, the five other constructors use
  five of the six task tables. The remaining table must share
  an output callback with the opposite arm. For the cleanup
  call, use the opposite arm's helper to find a unique FDE
  with the same instructions and external destinations except
  for one Arc release slot. The auxiliary helper search zeros
  external branch and RIP-relative memory displacements.
  The other eight fields require unanimous donor destinations.
  The final comparisons have no masks.
* The [verifier](verify.py) checks GNU readelf records, all
  fields, Capstone disassembly and the dispatcher evidence.
  Shifting each of 40 fields by eight bytes changes 40 positions.
  Substituting the other tables or the opposite cleanup rejects
  24 alternatives with 46 changes. Trying every other layout
  rejects 12 images with 192 changes. A bit flipped separately
  at every one of the 1,700 positions fails every time.

Only these constructors are established. The probe's futures,
their bodies, the original generic types and exact upstream
revision remain unproven. The pairing and layout observations
come from this binary, not an unseen test sample.

## Offline replay

Run at the repository root with a populated Cargo cache, Rust
1.95.0, GNU readelf, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. The locked Tokio and tikv-jemallocator 0.6.0 libraries
were built under two separate target directories for the
[blocking replay](../RE-002-node115-tokio-blocking-link/).
The commands below reconstruct them in clean directories.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-sized-bind-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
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
