# RE-004: instruction-level check of the #115 spot state views `0x2a80cb0` and `0x2a81550` against the crate models

- Component ID: RE-004 `assets` ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `dc3f513e52efe2ea5b8f8704e86b31269b276cdb`. No reference source was used. No library
  code changes; this adds a test, its vectors and this packet.
- Claim status: observation for the FDE extents, copy offsets, branch order,
  constants, Location records, slot relocations, callers and the interpreted
  relation between inputs and outputs of both bodies. Inference for every role
  name (TWAP, trigger, running, executed, side) and for the units. The open
  items are listed under Results.
- Scope included:
  - an interpretation of both view bodies, compared with an independent
    specification and replayed through the existing Rust models;
  - the copies of the `0x22e5090` record into both states;
  - the per-user B-tree insert of the trigger state;
  - the callers of both views.
- Scope excluded:
  - the bodies behind the stubs (outcome lookup `0x3c087b0`, formatter
    `0x141e3a0`, allocator, panic helpers);
  - the insert `0x26d5470` and the map helpers `0x2db1cb0`/`0x24227e0`;
  - where the running state is stored, and the parser `0x292a0c0`;
  - every progress gate.

## Relation to existing work

The packets under `RE-004-node115-spot-amount-batch-handoff/` model both views
in `src/node115-spot-scalar-conversions`:

- `0x2a80cb0` as `0x2d36e42` calls it, as `batch_scalars`, `batch_asset_key`
  and `indexed::batch_output`. The packets are `dual-divisor-consumer`,
  `rounded-interval`, `pair-key`, `indexed-key` and `batch-output`.
- `0x2a81550` as `side_two_scalars`, from `side-two-scalars`.

Their oracles re-code decoded operations from the bytes. The `side-two-scalars`
packet states it makes no claim about the key string, panics or allocation.

This packet adds an independent check. `tools/x86_115.py` executes the
instructions of both bodies, so every branch, store and constant is taken from
the binary. The resulting vectors are replayed through the existing models, and
cover the key text and the stop kinds on both routes.

`verify.py` re-derives, only as preconditions:

- the table identity at `0x60d448`/`0x5ed748` (`dual-divisor-consumer`);
- the minutes multiplier bound, excess 163 (`rounded-interval`).

## Question

Do the crate's models of `0x2a80cb0` and `0x2a81550` match the bodies? The
check covers every branch the bytes take for amounts, prices, intervals, keys
and stops. A further question: where else do the two states and views lead?

## Reproduce

Run from the repository root on Linux x86-64 with the hydrated artifact.
`verify.py` needs only the standard library and `tools/x86_115.py`. It reads the
ELF as data and never executes it. Observed tools: Python 3.12.3, rustc/cargo
1.95.0 and rustc 1.94.1.

```sh
p=research/work-items/RE-004-node115-spot-twap-view-units
c=src/node115-spot-scalar-conversions/Cargo.toml
python3 -B $p/verify.py      # --save rewrites records.json and tests/view_vectors.tsv
cargo +1.95.0 test --offline --locked --manifest-path $c --test view_vectors
cargo +1.94.1 test --offline --locked --release --manifest-path $c --test view_vectors
python3 -B $p/controls.py    # six planted model errors must each fail the test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` takes about 1.3 s. It first checks:

- the input SHA-256 and six FDE extents;
- 114 instruction anchors and 7 direct-call destinations;
- 10 slot relocations, 3 Location records and 7 constants;
- the three tables and the minutes multiplier;
- the callers of both views.

It then interprets both bodies on 2,078 cases and compares each result with an
independent Python specification. Finally it applies 20 one-byte mutations to
the bodies, each of which must change a result. Two runs give byte-identical
`records.json` and vectors.

`controls.py` plants six wrong rules in a scratch copy of the crate under
`work/`. The test must fail for each one and pass unmodified. `offline.log`
holds the observed output.

## Evidence

Coordinates are ELF virtual addresses. FDE extents come from `.eh_frame`.
`records.json` lists them with the SHA-256 of each body.

| Function | Extent | Bytes | Instructions |
|---|---|---:|---:|
| trigger view | `[0x2a80cb0, 0x2a8113f)` | 1,167 | 255 |
| running view | `[0x2a81550, 0x2a81a68)` | 1,304 | 275 |
| `round` | `[0x63efe40, 0x63efeb1)` | 113 | 24 |
| producer | `[0x2d36860, 0x2d3764c)` | 3,564 | anchors only |
| running-state builder | `[0x2d2e170, 0x2d2e979)` | 2,057 | anchors only |

### Stops (new)

Each `Stop` of the models is a native panic. The interpreter reaches the
panic helper with these arguments:

| `Stop` | Native panic | Location record |
|---|---|---|
| `PairIndex` | bounds panic `0x1680cbf` (slot `0x64df620`) with index = pair and length = `M+0x10` | `0x6492f08` = `l1/src/spot_meta.rs:590:25` |
| `TokenIndex` | `Option::unwrap` panic `0x1680c10` (slot `0x64df830`) | `0x64768d8` = `l1/src/spot_meta.rs:119:33` |
| `DecimalScale` | subtraction overflow `0x1681e40` (slot `0x64df848`) | `0x6476a30` = `l1/src/spot_meta.rs:1055:9` |

Both views use the same three sites in the same order:

1. pair bounds;
2. key;
3. amounts (base token checked only for a nonzero count);
4. interval;
5. price scale (quote token, then base token, then the u8 subtraction).

`0x2a80cb0` always takes the price step. `0x2a81550` takes it only when
`T+0x18` is nonzero. The key of `0x2a81550` is built by the same sequence as
in `0x2a80cb0`:

- lookup through slot `0x64e5a60` (`0x3c087b0`);
- `PURR/USDC` from `0x7db4e1`;
- template `0x433517` with `@`/`#` through `0x168a370` and the number through
  `0x1689420`.

### From the accepted record to the two states (static)

The producer calls `0x22e5090` at `0x2d36a84`. On tag `0x1a2`, byte `+0x10`
selects the route at `0x2d36b25`. `0x22e5090` writes 2 there when the source's
first qword is `0x8000000000000001`, and then also writes zero to `+0x30`.

| State | Built at | From the record | Other fields |
|---|---|---|---|
| `S`, 0x58 bytes (byte ≠ 2) | `0x2d36df5..0x2d36e27` | `+0x00`←`+0x08`; `+0x08`←`+0x10 & 1`; `+0x10..+0x38`←`+0x18..+0x40` | `+0x38` milliseconds; `+0x40` 20-byte user |
| `T`, 0x68 bytes (byte = 2) | `0x2d37084..0x2d37132`, then `0x2d2e272..0x2d2e2d4` | `+0x00..+0x28`←`+0x18..+0x40` | `+0x28` milliseconds; `+0x30`, `+0x38` zero; `+0x40` = 1; `+0x48` 12 bytes; `+0x54` user |

`0x2d2e170` computes `T+0x28` from the three dwords at `R+0x40..+0x4c`
(`0x2d2e19c..0x2d2e1a2`). It uses the constants `batch-output` decodes for `S`:
`0xfff506c5`, `0x15180` and `0x3e8` at `0x2d2e220..0x2d2e240`. It copies the
12 bytes at `R+0x4c` (`0x2d2e29a`, `0x2d2e2a6`) to `T+0x48`.

`S` is also copied (`0x2d36fad..0x2d36fd9`) into the value slot of a B-tree
keyed by the saturating identifier (`0x2d36fe1`). That tree is reached at `+0x8`
of the pointer `0x24227e0` returns after `0x2db1cb0(state+0x38, user)`. Its
node layout:

- u64 keys at `node+0x8+8i`;
- values with stride 0x58;
- a u16 length at `+0x42a`;
- children at `+0x430`.

An existing key is overwritten in place (`0x2d3741f..0x2d3746a`); otherwise
`0x26d5470` inserts it.

### Output bytes the models omit

From the interpretation:

- Neither view writes `+0x31..+0x37` or `+0x77`.
- `0x2a81550` does not write `+0x28..+0x2f`, stores 2 at `+0x30`, and when the
  price is absent leaves `round(T+0x10 * 1000.0)` at `+0x08`.
- `0x2a80cb0` writes `S+0x28 / P` to `+0x08` even when the price is absent.

### Callers (new)

A full rel32 scan of `.text` finds these call sites:

- `0x2a80cb0`: `0x229ce84`, `0x2c2f4f7`, `0x2d32c5f`, `0x2d36e42`;
- `0x2a81550`: `0x229c9a6`, `0x2c2f39d`, `0x2d2e2d4`, `0x2d30479`, `0x2d32c50`.

Three functions call both views: `0x229c670`, `0x2c2f020` (disassembled as the cancel core in
RE-001-node115-twap-cancel-empty-error-handoff) and `0x2d32af0`. `0x2d30479`
lies in `0x2d301b0`, which `quantity-accumulation` traces.

## Implementation and comparison

`src/node115-spot-scalar-conversions/tests/view_vectors.rs` (MIT) replays the
2,076 vectors in `tests/view_vectors.tsv`. The two allocation-failure cases are
not modelled.

- Trigger rows run through `indexed::batch_output`. Running rows run through
  `side_two_scalars`, with the key through `batch_asset_key`. Singleton link
  tables reproduce the stubbed lookup result.
- The test checks, at bit level:
  - the price tag and value, both amounts, the first price and side;
  - the executed amount and the `1e-8` notional, and the interval;
  - the zero reserved bytes, the user and the flag order (trigger route);
  - each stop kind, with the bounds-panic arguments.
- The models read the pair count only as `pair < len`. An in-bounds pair at
  index 4,096 or above therefore runs as pair 0. Its key is checked only when an
  outcome makes the key independent of the index, so 1,293 of 1,560 keys are
  checked in Rust. `verify.py` checks all of them.

Not compared in Rust:

- the `String` capacity and pointer;
- the inactive `+0x08`;
- unwritten bytes;
- allocation failure;
- the timestamps (`batch_output` derives them from clock words, while the
  vectors start from the stored milliseconds);
- the running-route user, flags and stamp, which `side_two_scalars` does not
  model.

`verify.py` compares all of these with the specification.

No compiled-byte comparison is made, and no identity claim is made.

## Results and limitations

- Interpretation: 2,078 cases, 0 mismatches.
  - `0x2a80cb0`: 780 ok, 126 pair panics, 88 token panics, 44 decimal panics,
    1 allocation failure.
  - `0x2a81550`: 780, 146, 72, 40 and 1.
- Coverage: 244 of 255 and 264 of 275 view instructions, and 24 of 24 `round`
  instructions. The unreached instructions are the ones after each diverging
  panic call, `ud2`, and the unwind landing pads.
- Mutations: 20 of 20 one-byte mutations of the bodies caught.
- Rust: the existing models match all 2,076 vectors; they needed no change.
  `stored_durations_round_trip` confirms whole minutes 0..10,081 survive
  `m * 60.0`.
- Controls: `controls.py` rejects six planted errors:
  - eager side-two price checks;
  - a 1e6 notional;
  - correctly rounded powers of ten;
  - a truncated interval;
  - an inverted outcome side;
  - the state-order flags.
- Clippy `-D warnings` on the crate fails on base at `indexed.rs:194`
  (`too_many_arguments`), which this change does not touch.
  `tests/view_vectors.rs` is clean with that lint allowed.

Still open:

- the bodies behind the stubs;
- the parser `0x292a0c0`;
- where `T` is stored;
- the meaning of the 12-byte `T+0x48` and of `T+0x40` = 1;
- the nonzero executed inputs from the other callers;
- the perpetual route;
- the original type names.

No progress gate is requested. Mapped, built, behavior and identity stay false
for `assets`.

Next question: `0x229c670` calls both views (`0x229c9a6`, `0x229ce84`). Find
what consumes the two 0x78-byte outputs there, and fix the decimal text emitted
for the amounts and prices: f64 formatting versus `WireQty`.

## Evidence fields

- Change types: non-ui
- Test results: on base `dc3f513e52efe2ea5b8f8704e86b31269b276cdb`, Linux x86-64. `verify.py`, both
  `view_vectors` runs, `controls.py` and `make verify` pass.
  `make catalogue-check` is in `offline.log`. Clippy is described above.
- Proof of change: the base has no instruction-level test of either view. With
  this change, 2,076 vectors interpreted from the bytes of
  `0x2a80cb0`/`0x2a81550` match the existing models bit for bit, and six
  planted model errors each fail the test (`offline.log`). The 20 mutated
  copies of the bodies are rejected by `verify.py`.
- Runtime logs: `offline.log` (RE-004, digest above, exact commands). No
  captured process was run, and nothing used the network.
