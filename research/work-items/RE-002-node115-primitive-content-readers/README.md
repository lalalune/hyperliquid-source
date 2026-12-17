# RE-002 · H256 and U256 through Serde content

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope and results

The [previous primitive-types census](../RE-002-i3929-serde-prim-vendor-wave1/)
already archived two qualifying bodies. The active
[HSE2](../RE-002-i3929-harness-same-extent-wave2/) records instead
compared different compiler output. This packet rebuilds the former
using Rust v0 symbol names to distinguish the type parameters and
retains the prior HSE2 failures in [comparison.json](comparison.json).
The earlier [license inventory](../RE-002-i3929-serde-prim-vendor-wave1/licenses.json)
records `primitive-types` 0.12.2 under MIT or Apache-2.0.

| #115 site | Compiler type | Prior primitive record | HSE2 | Difference | Raw bytes |
|---|---|---|---|---|---|
| `0x285f8f0` | H256 | 28 | 301 | offset 70 | 138 → 139 of 143 |
| `0x285fb20` | U256 | 29 | 302 | offset 72 | 234 → 235 of 251 |

Each new specialization compares 9 after the decoder call. The
old one compared 18. Both bodies agree at all 374 bytes outside
the five four-byte operands. The original compiler zeros remain
in place. Neither function is byte-exact after linking.

## Distinguishing equal bodies

The owned and borrowed content deserializers produce identical outer
functions, including their relocation layouts. Only the owned
specializations call the correct 503-byte string decoder. The
borrowed versions call a 294-byte decoder. Each node call target
matches the complete owned helper outside fields. Of the 215
and 119 equal-length FDEs, three in each group qualify. The
other four are previously registered peers with equivalent callees.
The target guided selection. Scores give raw agreements and
the number of differences outside fields for each FDE.

The verifier also checks the direct incoming calls, dynamic memcpy
import, slice failure destination and U256 panic location. The
compiler uses the versioned Cargo path and the node uses a vendor
path. Both refer to `primitive-types/src/lib.rs`, line 97 and
column 2. No path, caller, helper, peer or data bytes receive credit.

## Replay

The [offline log](offline.log) covers two isolated builds using
different prebuilt jemalloc archives through `JEMALLOC_OVERRIDE`.
With that variable unset Cargo builds the pinned allocator. The
locked dependencies must already be cached. Neither probe nor
target executes.

```sh
set -e
p=research/work-items/RE-002-node115-primitive-content-readers
prior=research/work-items/RE-002-i3929-serde-prim-vendor-wave1
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
export CARGO_BUILD_JOBS=2
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for i in 1 2
do
  cargo +1.95.0 rustc --offline --locked --release -p hl_i3929_spw1_prim \
    --manifest-path "$prior/harness/Cargo.toml" --target-dir "$tmp/build-$i" \
    --target x86_64-unknown-linux-gnu --bin hl_i3929_spw1_prim -- -Clinker=true
  python3 -B "$p/rebuild.py" --objects "$tmp/build-$i/x86_64-unknown-linux-gnu/release/deps"
done
```
