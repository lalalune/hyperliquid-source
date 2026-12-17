# RE-004: machine replay of the #115 spot quantity event `0x2d301b0` and the batch clock against the crate models

- Component ID: RE-004 `assets` ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `2fb1da489f9ce6792f389132caeb988a53bf8adc`. No reference source.
  Adds a test, its vectors, this packet, and one `#[allow(clippy::too_many_arguments)]`
  on `BatchJournal::append`. No behaviour change.
- Claim status: observation for the FDE extents, anchors, call edges, slot relocations,
  Location records and every interpreted result. Inference for role names (ring,
  tree, amount, fixed, bypass) and units. Open items are under Results.
- Scope included: whole-function interpretation of `0x2d301b0`, with
  `0x24cd630` run from its own bytes. Interpretation of the clock block
  `[0x2d36d3d, 0x2d36ddf)` of `0x2d36860`. Replay through
  `SideTwoStore::event_quantities` (and through it `accumulate_side_two`,
  `side_two_position` and `SideTwoStore::selected`) and through
  `indexed::batch_output` (`timestamp_ms`).
- Scope excluded: the bodies behind the stubs (`0x2dba200`, `0x2423d30`,
  `0x25f77a0`, formatter `0x41c9b70`, diagnostic `0x4524e40`, `0x2d30eb0`,
  converter `0x2a81550`). Conversion itself is covered by
  `../RE-004-node115-spot-twap-view-units`. Also excluded: real store contents,
  duplicate ring keys, `advance_side_two`, `dispatch_quantities`,
  `remove_side_two`, and every progress gate.

## Question

The landed packets `quantity-accumulation`, `quantity-ring`, `quantity-tree`,
`quantity-event` and `batch-output` (under `../RE-004-node115-spot-amount-batch-handoff/`)
checked their Rust models against oracles that re-propagate decoded operands. Do
the models agree with the instructions themselves when the bytes are executed in an
interpreter?

## Reproduce

Run from the repository root on Linux x86-64 with the hydrated artifact. The
interpreter is `tools/x86_115.py`, which reads the ELF as data. Observed versions:
Python 3.12.3, rustc 1.95.0 and 1.94.1.

```sh
p=research/work-items/RE-004-node115-spot-quantity-event-replay
c=src/node115-spot-scalar-conversions/Cargo.toml
python3 -B $p/verify.py --check   # without --check it rewrites records.json and both vector files
cargo +1.95.0 test --offline --locked --manifest-path $c --test event_vectors
cargo +1.94.1 test --offline --locked --release --manifest-path $c --test event_vectors
python3 -B $p/controls.py         # ten planted model errors must each fail the test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` takes about 5 s and is deterministic (seed 3908). It first checks the
input digest, 8 exact FDE extents, 39 byte anchors, 6 direct-call destinations,
3 slot relocations, 4 Location records, and that nothing on the path
`[0x2d36a51, 0x2d36b2d)` writes RBX. `offline.log` holds the observed output.

## Evidence

Coordinates are ELF virtual addresses. `records.json` lists each FDE with its SHA-256.

| Function | Extent | Role in the replay |
|---|---|---|
| `0x2d301b0` | `[0x2d301b0, 0x2d3082e)` | interpreted from the entry |
| `0x24cd630` | `[0x24cd630, 0x24cd74b)` | VecDeque search, interpreted |
| `0x2d36860` | `[0x2d36860, 0x2d3764c)` | clock block `[0x2d36d3d, 0x2d36ddf)` interpreted |
| `0x2dba200`, `0x2423d30` | FDE starts | stubs; the second returns the store descriptor |
| `0x2d30eb0` | `[0x2d30eb0, 0x2d3152e)` | stub, stops the run (`bypass`/`accumulate`) |
| `0x2a81550` | `[0x2a81550, 0x2a81a68)` | stub, stops the run (`convert`) |

Observed layouts, all read by the interpreted instructions:

- Store descriptor:
  - a first word other than `1<<63` selects the ring `{cap, ptr, head, len}`;
  - `1<<63` selects the tree `{root, height, len}` (`jno` at `0x2d30203`).
- Ring entries: 112 bytes, the key followed by the 104-byte value. A hit index is
  wrapped once against `cap` (`0x2d302a2`).
- Tree nodes:
  - keys at `+8`;
  - values at `+0x60`, stride 104;
  - `len` at `+0x4da`;
  - edges at `+0x4e0`.
- Event: tag u16 at `+0`; word at `+8`; row pointer and count at `+0x10`/`+0x18`.
- Rows: stride 648, with key `+600`, amount `+608` and fixed `+616`.

The four overflow diagnostics pass Location records `0x642d228` and `0x64374f8`
(`l1/src/qtys/mod.rs:831:1`), and `0x642d3e0` and `0x6432f40` (`:833:1`), with
kind 0 in EDI.

## Implementation and comparison

Event replay. There are 2,048 cases, alternating ring and tree.

- Rings use capacities n..n+3, including 0, with every head position, so
  199 hits sit on the wrapped half.
- Trees have heights 0–2 (hits: 258, 309, 157), an empty-root leaf and a null root.
- Keys form increasing progressions that cross 2^63, which exercises unsigned
  order. Lookups hit, fall between keys or fall outside the range.
- Tags: 200, 418, and others including 0x1c8, 0x1a3 and 0xffff.
- Words: nonnegative, `1<<63 | k` with k up to 255, and random negative values.
- Rows: 0–8, with mismatched keys, amount equal to fixed, and words near u64::MAX.

Routes observed:

| Store | missing | bypass | accumulate | convert |
|---|---:|---:|---:|---:|
| ring | 354 | 215 | 294 | 161 |
| tree | 300 | 213 | 339 | 172 |

Each case checks that:

- the native route and the selected entry's +48/+56 words equal an independent
  Python reading;
- the diagnostic count matches (1,593 calls);
- every other entry, and every other byte of the selected value, is unchanged;
- the converter receives the selected value's address and `context+0x90`;
- `0x2d30eb0` receives the five original arguments.

`tests/event_vectors.rs` replays all 2,048 vectors through
`SideTwoStore::event_quantities`. It compares the route, the post words and every
stored value. For `convert` it also compares the payload with `side_two_scalars`
of the native converter input.

Clock replay. There are 2,048 inputs: 20 years × 8 ordinals at the extremes,
plus random words, with seconds and nanoseconds at u32 extremes.
`tests/event_vectors.rs` compares `batch_output(...).timestamp_ms` with each
interpreted RSI.

Negative controls (all must change something; all did):

- one-byte patches of the native bytes:
  - mask bit 0 (changes 3 cases);
  - `cmovs`→`cmovns` (130);
  - `ja`→`jae` (197);
  - row-key `jne`→`je` (130);
  - ring `cmovae`→`cmovb` (313);
  - destination saturation `cmovae`→`cmovb` (232);
  - clock `cmovg`→`cmovne` (1,078);
  - `sar 0xd`→`sar 0xc` (986);
- Python spec mutants: 32-bit BT index, dropped sign test, inclusive predicate,
  per-row predicate, wrapping sums, ignored row key, and three clock variants;
- `controls.py` plants ten wrong rules in a scratch copy of the crate. Each is
  rejected and the unmodified copy passes;
- `corrupted_expectations_are_rejected` perturbs the expectations of every route.

## Results and limitations

- 2,048/2,048 event vectors and 2,048/2,048 clock vectors match the interpreted
  #115 bytes. No divergence was found in `event_quantities`,
  `accumulate_side_two`, the ring/tree selection, the tag-200 gate
  (64-bit BT of mask `0x7fc02f9`; index 2 for nonnegative words) or
  `timestamp_ms`.
- Observation: the 400-year branch `0x2d36d4f..0x2d36d71` never reaches the
  output. Every nonpositive year is at least 719,018 days before 1970, which u32
  seconds cannot offset, so all 1,020 such inputs clamp to 0.
- Limits:
  - stubs return normally, and formatting succeeds (AL = 0);
  - the panic at `0x2d307a2` is not exercised;
  - ring keys are unique and sorted. With duplicates, the native std search
    (`0x24cd630`, checks `back[0]` first) and the model's `VecDeque` may pick
    different matches.
- No compiled-code comparison and no gate requested.
- Next: interpret `0x2d30eb0` and compare `advance_side_two`, the minute limit
  from binary64 seconds and the time order at `0x2d31122` with the models landed
  in `558ae8844`/`6847095b0`.
