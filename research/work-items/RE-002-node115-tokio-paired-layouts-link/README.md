# RE-002 · Tokio task binding for 112- and 12,280-byte payloads

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only compiler outputs and static ELF data were read. No node or Rust probe ran.

## Result

Five additional OwnedTasks::bind FDEs match all 2,427 bytes.
The unlinked compiler sections matched 2,231. The
[comparison](linked-comparison.json) records each field, helper,
alternate layout and control digest. The [log](offline.log)
and [linked image](linked-code.bin) cover these five complete FDEs
in ascending address order.

## Method and limits

* The [probe](probe.rs) supplies two independently authored
  futures with explicit destructors. One holds 14 u64 values,
  the other 1,535. The shorter case copies seven vectors.
  The longer one calls memcpy for 0x2ff8 bytes. With sixteen
  codegen units and a ThinLTO import budget of 125, the [build](build.sh)
  emits two 485-byte and two 487-byte sections. Four FDEs share
  the same large payload size. This demonstrates a layout
  match without establishing the original concrete futures.
* Select a unique compiler candidate by FDE length and scheduler.
  The [paired dispatch analysis](../RE-002-node115-tokio-paired-tasks-link/)
  derives the scheduler family from independent callers. Its four
  or eleven archived compiler peers unanimously agree on the
  load offset through rdx, either 0x210 or 0x220. The five
  measured constructors never supply their own fields.
* Each held-out FDE uses the other thirteen same-scheduler
  table references and the opposite arm's callback to identify
  its own table. Identify the matching cleanup helper with one
  Arc slot changed. Only the auxiliary helper shape comparison
  clears external branch and RIP-relative operands. All common
  compiler fields require unanimous destinations from the
  archived peers. The displayed relocation labels omit LLVM
  suffixes. The final comparisons are unmasked.
* The [verifier](verify.py) checks readelf records, Capstone,
  helper pairs, all 28 tables and every field. Shifting each
  field separately by eight bytes changes 52 positions across
  49 trials. Trying the other tables or the opposite cleanup
  rejects 70 images with 133 changes. The other scheduler layout
  differs by three positions in each of five trials. A single
  bit flipped at each of 2,427 positions fails every time.

These five FDEs join fifteen census candidates and eight
[ThinLTO candidates](../RE-002-node115-tokio-paired-thinlto-link/)
in the fourteen identified constructor pairs. The original
compiler settings, exact package revisions and full library
equivalence remain unproven.

## Offline replay

Run at the repository root with a populated Cargo cache, Rust
1.95.0, GNU readelf, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. The locked Tokio and tikv-jemallocator 0.6.0 libraries
were built under two separate target directories for the
[blocking replay](../RE-002-node115-tokio-blocking-link/).
The commands below reconstruct them in clean directories.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-paired-layouts-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-rust-tls-runtime-census \
      research/work-items/RE-002-node115-rust-vendor-wave5-census \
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
