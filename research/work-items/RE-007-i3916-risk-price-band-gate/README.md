# RE-007: node #115 perp price-band gate 0x4488e00, including timed (stale) oracle prices, replayed against the Rust model

- Component ID: risk (task RE-007, acceptance issue #3916). The gate carries the source location
  `l1/clearinghouse/oracle/oracle.rs:438:18` (RE-001-node115-loc-edge-448959f). The Rust model is
  `Exchange::perp_price_allowed` in [src/exchange/src/perp_match_entry.rs](../../../src/exchange/src/perp_match_entry.rs).
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (emulated #115 results on 192 vectors, 188 replayed against the model
  with 0 divergences, 13 binary mutation controls, 5 model mutation controls). The field names below
  are inferences. Unknowns are listed at the end.
- Scope: behaviour only. No byte window is registered and no progress gate changes. This addresses
  the behavior gate's open item "stale oracle data": the timed-price expiry is now checked on #115
  bytes, not on self-derived expectations.

## Reproduce

```sh
python3 research/work-items/RE-007-i3916-risk-price-band-gate/verify.py
cargo +1.95.0 test --offline --manifest-path src/exchange/Cargo.toml --test price_band_115
```

`verify.py` checks the target digest, the FDE extents, the f64 constants and GOT slots. It then
re-runs `emulate.py --self-test`, which re-emulates every vector, requires equality with
`vectors.tsv` and runs the mutation controls. `emulate.py --write` regenerates `vectors.tsv`.
Python 3.12 and the shared interpreter `tools/x86_115.py`. The captured node is never executed:
its bytes are read as data and interpreted. Raw output is in `offline.log`.

## Evidence

Every function on the measured paths runs live from #115 bytes. Only the panic entry points are
hooked, and each hook stops the run with its label:

| FDE | Size | Role |
| --- | ---: | --- |
| 0x4488e00..0x44895ee | 2,030 B | gate: `(house rdi, asset rdx, side cl, price r8, &now r9) -> bool` |
| 0x38bb170..0x38bb325 | 437 B | timed price: record +0x40 if `now <= stamp + TTL`, else 0 |
| 0x15ed960, 0x162a9a0, 0x16290d0 | 545, 354, 556 B | chrono helpers: TTL seconds to a duration, time plus duration, date plus days |
| 0x4551d60..0x4551e81 | 289 B | binary search over the ring-buffer form of a `(u64, f64)` map |
| 0x3c43150..0x3c432f4, 0x4556c50 | 420 B, - | margin-table resolver and its table search (built-in id < 50 or custom) |

The gate's only other code is the ring-buffer and B-tree descent inlined at three sites. Every
listed FDE is entered by some vector (746 distinct instruction addresses).
0x63efe40, the rounding helper 0x15ed960 calls for negative inputs, is not reached by positive TTLs.

Observed layout of the record in rdi (the offsets the bytes read):

- +0x08/+0x10: per-asset metadata pointer and length (stride 0x20). +0x18 is the margin-table id
  passed to 0x3c43150. A nonzero byte at +0x1c selects the dual check.
- +0x30..+0x58: the margin-table store fields read by 0x3c43150 (`rsi` = the same record).
- +0x50: DEX index. `asset / 10000` must equal it; otherwise 0x44895c1 panics.
- +0x148/+0x150/+0x158: per-asset price records (stride 0x60): +0x00 u64, +0x20 u64, +0x40 timed
  price, then +0x50/+0x54/+0x58 date, seconds and nanoseconds (chrono words).
- +0x318, +0x338, +0x358: three `u64 -> f64` maps. Each is a ring buffer `(cap, ptr, head, len)` of
  16-byte rows, or the tag `i64::MIN` followed by a B-tree root and height (leaf keys at +0x8,
  values at +0x60, `len` u16 at +0xba, edges at +0xc0).
- +0x378: `i64::MIN` selects the Main path (60 s TTL, mark reference, dual check allowed). Any other
  value selects the other-DEX path (1800 s TTL, +0x20 reference, the +0x1c flag ignored).

The constants are decoded from their rip-relative loads (verify.py): primary default 0.5 (0x459490),
secondary default 2.0 (0x458eb0), tier fallback 0.2 (0x4592d8) when the first tier's byte is below 6
(otherwise 1.0 / byte), addend -1.0 (0x458dc8), and TTL 60.0 (0x459718) or 1800.0 (0x4592f8).

Behaviour as executed: the gate computes `adverse = price / reference - 1` (u64 to f64 as unsigned),
negated when the side byte is nonzero, and passes if `adverse <= width`; NaN fails. The reference is
the timed price when 0x38bb170 returns nonzero; otherwise it is +0x20 off Main or when flagged, else
+0x00. Flagged Main entries also need `price / +0x00 - 1 <= secondary` (default 2.0). The deadline is
inclusive: `now == stamp + 60 s` still uses the timed price, and 1 ns later the gate falls back.
This holds across midnight and for a leap-second stamp (nanoseconds >= 1e9).

## Implementation and comparison

[src/exchange/tests/price_band_115.rs](../../../src/exchange/tests/price_band_115.rs) rebuilds each
row as model state and calls `perp_price_allowed`. The mapping:

| #115 field | Model |
| --- | --- |
| +0x00 | `order_caps.reference_prices[asset]` |
| +0x20 | `oracle_prices[local]` |
| +0x40 + stamp | `MatchBands::timed_price` |
| +0x1c | `MatchBands::flagged` |
| the three maps | `normal`, `primary`, `secondary` |
| first tier byte | `OrderRisk::first_tier_leverage` (`None` for an empty table) |
| +0x378 == i64::MIN | Main DEX at Pdi 0; otherwise HIP-3 at Pdi 1 |
| side byte | `Side::Bid` for 0, `Side::Ask` otherwise (node115-assets polarity) |

Result: 188 of 188 non-panic rows are equal (101 allow, 87 deny). No model change was needed.

Vector families (`vectors.tsv`, ids name them):

- Main normal width at 0.25 boundaries, both sides.
- First-tier fallback for bytes 0, 1, 5, 6, 10, 40, 255, an empty table, and built-in tables 3 and 20.
- All map forms: ring buffer with a wrapped head, single-leaf B-tree, and a two-level B-tree with a
  leaf hit and a separator hit, each with and without neighbouring keys.
- Timed prices: before, equal, 1 ns after, earlier than the stamp, next day, zero price, across
  midnight, and a leap-second stamp.
- Dual check: every combination of primary/secondary set or default, nine prices per side, and fresh
  or stale timed prices.
- HIP-3: flag on and off, normal width, and the 1800 s window (inclusive, then 1 ns later).
- IEEE edges: zero mark, 0/0, NaN, negative and infinite widths, and u64 values above 2^53 and 2^63.

Mutation controls, each changing at least one result: 13 one-instruction patches of #115 bytes in
memory. They cover the Main-tag branch, the flag branch, the tier threshold 6, both side negations,
the secondary branch, both timed/fallback branches, the deadline date and nanosecond comparisons,
and the 60 s TTL, 0.5 and 2.0 defaults (retargeted constant loads). Five model mutations, each
failing the Rust test: TTL 61, strict `<`, `max(6)`, primary default 0.4, and a mark reference in
the dual first check.

## Results and limitations

- No gate changes. This is a behaviour comparison of one 2,030 B first-party function and its
  callees, not byte identity.
- Panic rows (4): metadata index out of range and DEX mismatch both reach `unwrap` on None at
  0x44895c1, and a missing price record reaches the bounds panic. The model looks these up by key
  and returns `Err` or uses a different slot instead. This is a documented divergence on states the
  node indexes directly, and it is not tested.
- Not exercised: the B-tree form of the tier table (0x44890be..0x448915e), and the
  deadline-overflow fallback to the constant 0x4679d0. Also not exercised: the negative-duration
  path of 0x15ed960, since TTLs are constants.
- The inputs are built in the layout the bytes read. The callers' argument provenance (0x23ebea0
  and the resting branch) is not traced here, so the field names (+0x00 = mark, +0x20 = oracle)
  follow the model's reading.
- Correction (later evidence, the reading above is kept as recorded): the oracle price write
  loop 0x2d193f0 stores list 0 at row +0x00, list 1 at +0x20 and list 2 at +0x40, and the
  label order is `Spot`, `Mark`, `ExternalPerp`
  ([RE-007-i3916-risk-oracle-price-write](../RE-007-i3916-risk-oracle-price-write/README.md)).
  So +0x00 is the Spot slot and +0x20 the Mark slot; the gate's behaviour is unchanged.
- Next: trace the callers' r8/ecx/r9 provenance at 0x23ecefd and 0x23edf88, then emulate the fill
  body 0x44859a0 with a stale timed price to extend the same check to settlement.
