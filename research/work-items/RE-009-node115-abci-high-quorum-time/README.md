# RE-009 #3923 · Quorum history and its timestamp writers

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `44021b4547a77789dbe78e88ca2501a922a83020`. Static ELF VAs throughout.

The [wave 2 audit](../RE-009-i3923-abci-l1map-serializers-wave2/rule-h-dups.json)
withdrew the 24-byte-row map at `0x4da9220` because its old stub-based comparison
could not distinguish sequence writers. This probe uses the in-tree
[hybrid iterator](../RE-009-i3923-abci-rmp-serde-wave12/abci_rmp_harness/base_l1map/src/lib.rs)
with a newly authored sequence serializer and two distinct compiled value serializers.
The old comparison and negative evidence remain intact.

## Observations

Both quorum FDEs at `0x5af9430` and `0x5af9ac0` write `htm` from `0x93e915`
and pass the field at +0x60 into the map at call sites `0x5af9592` and `0x5af9c22`.
The map selects tree or ring traversal, scales by 24 for the ring and passes a
nine-word iterator to `0x52e6d40`. At `0x52e701a` the latter loads a full word
for tuple element one. The two tuple helpers `0x5324b20` and `0x5320e60` forward
unsigned integers to `0x57d00b0` and `0x57cfd20`. Element two calls
`0x5af8830` at `0x52e70ea` or `0x5af8590` at `0x52e7283`.

The direct writer tests +0xb for map mode and writes a single key `t` from
`0x93e631`. The buffered writer tests +0x1b and emits the map or array header
and optional fixstr key inline. Its three capacity checks call `0x5963a10`.
Both pass the four bytes `Time` at `0x459f78` to different newtype instances.
This length bypasses the ten-byte extension dispatch. The direct path goes
through `0x52fd6d0 → 0x5307510 → 0x57cf860`, the buffered path through
`0x52f9680 → 0x5307170 → 0x57cf5d0`.

## Comparison

| Native FDE, end exclusive | Rust function | Raw equal | Equal outside RELA | Fields |
|---|---|---:|---:|---:|
| 0x4da9220..0x4da92fe | History::serialize | 218/222 | 218/218 | 1 |
| 0x5af8590..0x5af86d0 | HeightTime::serialize, buffered | 304/320 | 300/300 | 5 |
| 0x5af8830..0x5af891d | HeightTime::serialize, direct | 217/237 | 213/213 | 6 |

Three normalized-only windows, 739/779 raw bytes, 731/731 non-relocation
bytes, no unmatched window in this selection. [records.json](records.json)
gives the native FDE and compiler STT_FUNC coordinates, raw differences,
field offsets, symbols, both destinations and direct helper calls.
[bodies.bin](bodies.bin) concatenates complete, unchanged linked Rust functions.
Only the nine direct call PLT32 and three RIP LEA PC32 fields are normalized.
The verifier decodes signed displacements on both sides, checks compiler RELA
kind, width, addend and symbol VA, and verifies literal content or helper
identity at the resulting addresses. Native kinds are inferred from the
instructions since the capture lacks the compiler's static RELA records.

The compiler outlines the pair loop into a closure reached twice from
`collect_seq`. Both unsigned writers and both recovered value functions
are checked in that closure. The RMP bindings use marker families, length
thresholds and a raw-equal 78-byte Marker::to_u8. The two newtype instances
are distinguished by their collect_str and underlying write_str paths.
The checks reject a swap even when the ordinary masked comparison passes.

## Limits and replay

Height as the key's meaning, chrono::NaiveDateTime as the inner 12-byte
type and the exact timestamp rendering remain hypotheses. The epoch and
storage tests cover the probe. Helper identity here means the operation
and writer path. Helper bodies remain outside credit. In particular
collect_seq measures 1,082 vs 2,320 bytes, the newtype adapters 183 vs 172,
header writers 713 vs 735 and direct write_str 1,270 vs 1,201.
The next question is how to recover the native pair loop's inlining and
tuple fallback. Data placement, indirect calls, unwind equivalence and
full ABCI identity remain open. No gate change.

From the repository root on Linux x86-64, use Rust 1.95.0 (59807616e),
Cargo, a C toolchain for jemalloc, Python 3.12, pyelftools 0.33 and Capstone
5.0.7. The probe uses edition 2021, ThinLTO, 16 codegen units, optimization
level 3, checked overflow and tikv-jemallocator 0.6.0. All dependencies
resolve locally. The verifier uses two independent empty Cargo homes and
target directories, path remapping and linker `--emit-relocs`.
Only Rust unit tests execute reconstructed code. See [offline.log](offline.log).

```sh
p=research/work-items/RE-009-node115-abci-high-quorum-time
python3 -B "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/test-htm" cargo test --offline --locked --manifest-path "$p/probe/Cargo.toml"
python3 -m unittest -v tests.test_abci_high_quorum_time_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
