# RE-002 #3929 • Registry initialization callers in node #115

Linux x86-64 node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Static offline comparison.

## Candidates for the coordinator

The base byte-coverage windows have no overlap with these two complete FDEs.
Suggested dependency attribution is Rust std/core instantiated for the
revm-precompile registry. Offsets refer to the source-derived linked-code.bin.

| VA | End exclusive | Offset | Role inferred from the Rust object | Equal bytes |
|---|---|---:|---|---:|
| 0x5bee490 | 0x5bee500 | 0 | FnOnce vtable shim | 112/112 |
| 0x5bee230 | 0x5bee2a0 | 112 | Once::call_once_force closure | 112/112 |

The [lookup investigation](../RE-021-blake2b-lookup-115/README.md) identifies
the second caller. Direct calls at 0x5bee4b3 and 0x5bee253 both reach
0x5c18c60. The adapter LEA at 0x5bee345 selects 0x64c0020. Its RELATIVE
slots +24 and +32 identify the two entries in the same order as the source
object's vtable relocations. That order distinguishes otherwise identical
unlinked bodies. This does not establish that both slots run in production.

Both bodies clear the captured pointer and branch on its previous value.
The non-null path zero-extends one byte into ESI, passes stack storage in
RDI, calls the builder, then copies five 16-byte chunks and one eight-byte
tail to the destination before returning. The null path calls the shared
failure helper. The verifier checks the indexed extents against raw PC-relative
.eh_frame records, decodes the complete bodies and checks both paths.

## Reconstruction and limits

The independent MIT Rust probe uses OnceLock with a by-value byte and an
88-byte aligned-to-eight result. A borrowed byte introduced an extra load.
An external Rust declaration produced a GOT call. The local non-inlined
stand-in preserves a direct call. Only the two compiler-generated callers
are compared. The stand-in supplies no registry semantics or credited bytes.

Each object body initially differs at nine bytes. All six zero relocation
fields are filled from source offsets and addends using signed S+A-P
(or the GOT slot for S). No measured displacement supplies a placement.

* PLT32 uses the builder from the [registry replay](../RE-002-node115-revm-precompiles-link/README.md).
  The verifier rechecks its three linked bodies (9,403 bytes) and both
  reference lock hashes. That replay uses wave 5 revm-precompile 41.0.0
  with wave 3 helper order. The wave 5 Cargo.lock pins the public archive
  SHA-256 `6d785931e4b8750cf9d79c808c22f05979c8d191baafc8badd4651db82584c1c`.
* PC32 uses the compiled once.rs 219:49 record after rustc path remapping.
  Content alone leaves 41 candidates. The placement hypothesis is sharing
  with the separate provider closure at 0x5bee2a0. Its LEA at 0x5bee2c6
  selects 0x64c00b0 and its indirect call uses the same GOT slot.
* GOTPCREL uses the unique RELATIVE slot for the prior
  [unwrap_failed placement](../RE-002-node115-tokio-tcp-error-helpers-link/rebuild.py)
  at 0x1680c10. No helper credit is requested.

The 12 fork paths agree with RE-002-node115-vendor-inventory and the
first offset and count agree with RE-002-build-provenance. Rust 1.95.0
reproduces these callers with no external crates. The reference graph was
not rebuilt here. Earlier [crypto comparisons](../RE-002-node115-revm-crypto-link/README.md)
also use 36.0.3. Neither the callers nor the paths uniquely pin the private
fork, original types, Cargo graph, release flags or private behavior. No
relocation remains open in these two windows. No gate or registry changed.

## Evidence

Change types: non-ui

Test results: On the base above, make doctor and make verify passed before
packet creation (9,673 manifests, 70,687 entries). Replay from the repository
root with the existing #115 index and the versions in [offline.log](offline.log).

```sh
set -e
p=research/work-items/RE-002-node115-dep-forks-revm-precompile-proof
python3 "$p/verify.py" >work/registry115.log
diff -u "$p/offline.log" work/registry115.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Two source sections link to 224 equal bytes without masks.
The verifier independently flips a conditional displacement, a builder call
displacement and a GOT displacement in each target slice after digest
validation. The same byte comparison rejects all six corrupted inputs.

Runtime logs: [Raw offline replay](offline.log) for the Python command above.
No target execution. Rust standard library [MIT license](../RE-002-node115-revm-precompiles-link/RUST-LICENSE-MIT).
