# RE-002 · Crossbeam epoch reclamation and panic paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked source bodies](linked-code.bin) reproduce 31 FDEs and
5,728 bytes. The unlinked objects agreed in 5,031 positions. Nineteen
prior records advance to exact and twelve new entries add 749 bytes
to the denominator. The [five aligned runs](linked-text.bin) include
five prior exact FDEs and 263 padding bytes, all regenerated from
source. Only the new and upgraded methods receive credit.

| Start | Stop, exclusive | FDEs | Bytes | Padding |
| --- | --- | ---: | ---: | ---: |
| 0x168aa30 | 0x168be60 | 22 | 5,168 | 151 |
| 0x5bb1800 | 0x5bb1a60 | 5 | 608 | 35 |
| 0x5c731f0 | 0x5c73200 | 1 | 16 | 5 |
| 0x5c78360 | 0x5c78390 | 3 | 48 | 21 |
| 0x5c825b0 | 0x5c827c0 | 5 | 528 | 51 |

## Findings and controls

* The [Rayon build](../RE-002-node115-rayon-link/README.md) supplies
  crossbeam-epoch 0.9.20 and panic_unwind from Rust 1.95.0.
  The sole RELATIVE pointer to Deferred's no-op pins the adjacent
  source records and both Once function pointers. The 46-byte
  closures have the same shape. Their order follows that table.
  The aligned UNPROTECTED guard follows the unique unaligned-pointer
  literal. Its GOT entry lies between independently placed epoch
  methods. The [OpenSSL probe](../RE-002-node115-openssl-probe-link/README.md)
  supplies bounds for the zero and one words and a distinct
  assertion-helper witness. All 22 contiguous epoch methods match.
  These hits alone cannot identify the whole original crate graph.
* The single-byte panic_unwind CANARY immediately precedes the
  [parking_lot reader-count literal](../RE-002-node115-percent-parking-link/README.md)
  at 0x93fcd4. Two separate full methods consume that byte. Neighboring
  addresses fail. The panic and exception cleanup paths reach the
  two separately reconstructed 177-byte std methods in the last run.
* The 11-byte result drop precedes the independently exact addr2line
  drop section. The short backtrace wrappers follow object order, with
  the earlier rust_oom entry in the middle and three consecutive GOT
  slots. Only one Stderr write_fmt shape follows both stderr writer
  sections in order. These checks establish placement for rust_panic.
  The two writer bodies remain outside the credited intervals.
* For each 177-byte panic handler, the [verifier](rebuild.py) links
  21 possible I/O error records against 17 possible locations. Both
  complete-body comparisons independently select 0x64c39a8 and
  0x64c4378. Each final method uses only the other method's choice.
  The [raw report](linked-comparison.json) retains the 714 trial
  hashes, 188 single-field or byte controls on the credited sections,
  11 controls for earlier exact methods and 15 alternate placements.
  No target instruction operand supplies a relocation value.
* The neighboring 11-byte FDE at 0x168be60 remains outside the epoch
  proof. Neither the probes nor the node were executed. Other library
  instances, static data and whole-ELF identity remain open.

## Offline replay

Use the Rust 1.95.0 toolchain with GNU as and ar, Rust LLD, Python
with pyelftools 0.33 and all locked archives cached. The
[Rayon lock, notices and logs](../RE-002-node115-rayon-link/README.md)
apply unchanged to these source objects. Rust retains its own terms.
[Both replays](offline.log) agree across those two build directories.

```sh
p=research/work-items/RE-002-node115-crossbeam-epoch-link
base=research/work-items/RE-002-node115-tokio-runtime-link
rayon=research/work-items/RE-002-node115-rayon-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show e1cf3043beafed90ffe62bb7c58b364054d95124:research/byte-windows.json > "$d/latest.json"
bash "$base/compile.sh"
bash "$rayon/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
