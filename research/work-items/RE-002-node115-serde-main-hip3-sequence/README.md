# RE-002 · MainOrHip3 byte-sequence readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope and results

The active [HSE3](../RE-002-i3929-harness-same-extent-wave3/)
records 70 and 225 disagree at offsets 6, 43 and 145.
[Batch 9](../RE-007-node115-dex-registry-identity-batch-9/) already
includes the correct compiler function in records 45, 132 and 202,
but only the last was active under its decoder ID. This comparison
checks that attribution against a new build and retains both earlier
HSE3 observations.

| Caller | Sequence | Byte reader | Prior decoder record | Raw agreements |
|---|---|---|---|---|
| `0x184b270` | `0x233d7b0` | `0x2bc3200` | 45 | 158 → 161 |
| `0x2fd1aa0` | `0x3b6ab40` | `0x449fc10` | 132 | 158 → 161 |
| `0x4822800` | `0x4e15d40` | `0x549dfb0` | 202 | peer only |

Only one of six complete 176-byte compiler functions matches the
two candidates outside compiler fields. Exactly three of 114
equal-length .text FDEs qualify for it. The selection used the
node. The [comparison](comparison.json) retains all three caller
paths, prior failures, per-source mismatch counts and the score
list of raw agreements and non-field differences.

The first two rows contribute 322 of 352 raw bytes and agree on
all 320 bytes outside fields. Eight operands stay at their original
zero values. Neither entire linked function matches. The shared
source body is stored once at offset zero.

## Independent checks

Each 4,409-byte caller reaches its sequence at operand 2,880. The
sequence calls the byte reader at operand 99. Its Expected table
and formatter resolve to `enum MainOrHip3`. Both byte readers pass
the displacement-only peer check against the third and match the
complete compiler function outside fields. The dynamic import is
`memcpy` and the overflow path points at the add-overflow helper.
The compiler and node panic locations share the Serde source suffix,
line 1,096 and column 17. Checkout prefixes differ. No equality is
claimed for caller bodies, helper bytes, paths, data or relocations.

## Replay

The [offline log](offline.log) records two isolated builds and tests
of individual byte corruptions, shifted extents, changed references
and omitted fields. [Serde](SERDE-LICENSE-MIT) retains its upstream
license.

The comparison used the batch 9 ThinLTO import limit and existing
jemalloc archives through `JEMALLOC_OVERRIDE` to skip rebuilding C.
The commands below allow Cargo to build the pinned allocator by default.
The disabled final link only preserves compiler outputs. No target or
probe executable runs.

```sh
set -e
p=research/work-items/RE-002-node115-serde-main-hip3-sequence
prior=research/work-items/RE-007-node115-dex-registry-identity-batch-9
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
export CARGO_HOME="$tmp/empty" CARGO_BUILD_JOBS=2
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"
for i in 1 2
do
  cargo +1.95.0 rustc --offline --locked --release -p alt_state_decode_bin \
    --manifest-path "$prior/harness/Cargo.toml" --target-dir "$tmp/build-$i" -- -Clinker=true
  python3 -B "$p/rebuild.py" --objects "$tmp/build-$i/release/deps"
done
```
