# RE-004 node #115: JSON reader of `MedianStreamTracker<f64>` (`0x40d4800`)

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Related issue: #3906. Static analysis only; the
captured node was never run.

## Question

Which record does the 4,602-byte `serde_json` struct reader at `0x40d4800` read, and which source shape gives its code?

## Result

`deserialize_struct` of `MedianStreamTracker<V>` for `V = f64`, on `serde_json::de::StrRead`. The derived reader of the
record below equals the complete `.eh_frame` range outside the relocation fields: 1 window, 4,602 bytes. `census.json`
holds the raw-equal count and all operand fields.

```rust
#[derive(Deserialize)]
pub struct MedianStreamTracker<V> { v: L1Map<_, _>, m: Option<V>, b: BucketGuard }
```

## Observations

- The error text at `0x7c4ea6` starts with `struct MedianStreamTracker with 3 elements`.
- The sequence branch reads `v` (`0x3c9a360`), then `m` (`0x45165b0`), then `b` (`0x469b8c0`), so that is the declared order.
- `v` and `b` are required. A missing `m` gives `None`. Unknown keys are skipped (`ignore_value`), so the record does not
  deny unknown fields.
- `m` holds an `f64`: its payload moves through `xmm0`.
- The rows of `v` are 48 bytes wide, in the ring form as well as in the tree form.
- `b` is a newtype around the two-field record at `0x40a1400`: the key branch calls that reader, the sequence branch calls
  the newtype reader.

## Inferences and stand-ins

- `v` is a stand-in with the layout and drop code of the 64-entry map; its key and value types are not visible here.
  The map reader itself (`0x3c9a360`) is matched in `RE-002-node115-elf-json-small-map`.
- That the record has a type parameter is inferred from code: without it rustc merges two `invalid_length` calls and the
  function has 4,555 bytes. Other packets model the MessagePack readers of this record with the same parameter.
- `keep_tree`, `GasAuction` and `Rate` only give shared functions a second user, so that they stay out of line as in the node.
- The component is the one that the registry gives the MessagePack readers of this record.

## Controls

- Negative builds: the record without a type parameter gives 4,555 bytes; fields `m` and `b` exchanged give 4,555 bytes. Neither matches.
- `compare.py --verify` flips one unmasked byte and requires a mismatch; `--rebuild` compares a second, separate build.
- Every constant, code and relocated-data operand passes the operand check of the census.

## Reproduce

```sh
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
P=research/work-items/RE-004-node115-median-stream-tracker-json
cargo +1.95.0 rustc --manifest-path $P/Cargo.toml --offline --locked --release --target-dir work/median-stream \
  --features second -- -Csave-temps -Clinker=true
python3 -B $P/compare.py --verify --rebuild work/median-stream/release/deps
python3 tools/run_tests.py --only tests/test_node115_median_stream_tracker_json.py
```

Nothing is linked. The harness uses the field types of `RE-002-node115-elf-json-struct-readers` by path.

## Gaps

Callers were not mapped. Call targets are checked to be function starts, not the same callee. This packet closes no gate.

Owner correction (2026-12-24, dex-registry lead, #3920): the MedianStreamTracker readers 0x18cee20 0x19ada30 0x30f0ee0 0x4b68980 0x4c17d60 (rmp any_inner), 0x40d4800 (JSON) and the family_b visitors 0x186ce80 0x48414c0 move from dex-registry to foundation, and 0x334d170 to exchange. Each direct caller lies in a registered window of that component: the L1Map<ReferenceOracleKey, MedianStreamTracker> visitors and tuple visitors (foundation; 0x40d4800 from the foundation ValidatorL1StreamTracker JSON reader 0x4029300) and the exchange ValidatorL1StreamTracker decoder 0x3387290 (0x334d170). The sibling visitors 0x186cbb0/0x4841730, the expecting functions and the JSON readers 0x1e9c640/0x1ed02e0/0x3ffdde0 were already foundation. Bytes, bodies and relocations are unchanged; the rows are in RE-001-node115-function-owners/moved-windows.tsv.
