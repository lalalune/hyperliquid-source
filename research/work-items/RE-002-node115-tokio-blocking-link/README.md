# RE-002 · Tokio scheduler setup and worker handoff

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static checks only. Neither the probes nor the captured program ran.

## Result

The [linked image](linked-code.bin) reproduces fourteen 510-byte
`with_scheduler` FDEs and fourteen 685-byte `spawn_blocking` FDEs.
The two unlinked templates matched 14,296 bytes across all 28
registrations. With placement, 16,730 of 16,730 bytes match without
masks. The [log](offline.log) lists every exclusive address range and
prediction. The [report](linked-comparison.json) includes every
relocation and negative image digest.

## Evidence

* Rebuild the [blocking probe](../RE-001-node115-foundation-blocking/)
  with the existing [worker harness](../RE-001-node115-foundation-blocking-handoff/).
  Follow the compiled scheduler setup's offset 377 relocation to its
  worker, and that worker's offset 167 relocation to its task table.
  The exact Rust names connect the three objects. The source table
  has seven callback relocations and three trailing words, 88, 32 and
  48. All 14 target RELATIVE references to the separately registered
  drop_abort_handle at 0x2b172b0 occupy slot five of a matching table.
  Each table shares the same seven callback addresses at FDE starts.
* For every prediction, withhold the entire destination FDE from
  the evidence used to place it. Require unanimous agreement among
  the thirteen other members of its cohort on every shared PC-relative
  destination. The [builder](../RE-002-node115-tokio-builder-link/)
  at 0x5cf9600 supplies the independently checked context TLS offset
  for the relaxed scheduler load. Recreate the opcode and immediate.
* Test a one-to-one mapping between scheduler setups and the fourteen
  worker entries in the frozen ledger, and between workers and the
  fourteen task tables. Remove the thirteen distinct peer destinations
  from the respective sets. Use the sole survivor to resolve the
  remaining operand. The earlier handoff analysis motivated these
  hypotheses. Its decoded bindings do not enter the predictions.
  This is a conditional reconstruction using the target's sibling
  layout. It does not establish the original link order or identify
  the erased capture types.
* [Independent verification](verify.py) recovers all 98 callback
  pointers from GNU readelf, checks every complete FDE and reverses
  every field to the original compiler digest. Shifting each of the
  616 fields by eight bytes produces 621 differences. All 364 other
  worker or table choices fail with 713 differences. Flipping one
  bit at each of the 16,730 byte positions fails equality each time.

These are existing dependency ranges under the foundation component.
No additional first-party code, helper bodies, package identity or
whole-program equivalence is claimed. The candidate Tokio 1.53.1 and
tikv-jemallocator 0.6.0 builds retain their upstream licenses.

## Offline replay

Use Rust 1.95.0, GNU readelf, Python 3.14, pyelftools 0.33 and a
local Cargo cache covering the two locked manifests. The report
drops path-dependent LLVM suffixes from symbol display names only.
The hashes of the unlinked code and the final comparisons cover
every byte. Run from the repository root.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-blocking-link
base=research/work-items/RE-001-node115-foundation-blocking
ledger=$(mktemp)
git show a33014b355f5db34786f6a688399d6d453874853:research/byte-windows.json > "$ledger"
for rep in a b; do
    w=$(mktemp -d)
    CARGO_TARGET_DIR="$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
      cargo +1.95.0 build --release --locked --offline -j1 --manifest-path "$base/Cargo.toml"
    CARGO_TARGET_DIR="$w/allocator" cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$base-handoff/build.sh" "$w/tokio/release/deps" "$w/allocator/release/deps" "$w/4" 4
    python3 -B "$p/rebuild.py" --registry "$ledger" --target-dir "$w/4"
done
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
