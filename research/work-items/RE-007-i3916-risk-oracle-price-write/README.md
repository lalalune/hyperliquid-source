# RE-007: the #115 oracle price write loop 0x2d193f0 (daily band, 1% kind-1 clamp, mark override)

- Component ID: risk (task RE-007, acceptance issue #3916; `l1/src/clearinghouse/oracle/oracle.rs`
  update path).
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: repository base 697fc96b55; no reference source used, nothing copied.
- Claim status: observation (99 vectors interpreted on the #115 bytes of the loop and of its twin,
  with 10 instruction mutation controls) and implementation (`clearinghouse::oracle_write`, which
  reproduces all 99 rows; 15 model mutants each fail the replay). Names are inferences; the unknowns are listed at the end.
- Scope: the loop 0x2d193f0 (3,872 B, complete FDE) and its twin 0x5180e40 (3,935 B) from entry
  to return, and the mark-override pass 0x38bb330 (1,343 B) that both call. No byte window is
  registered and no gate changes.

## Reproduce

```sh
python3 research/work-items/RE-007-i3916-risk-oracle-price-write/verify.py
cargo test --offline --locked --manifest-path src/clearinghouse/Cargo.toml --test oracle_write_115
python3 research/work-items/RE-007-i3916-risk-oracle-price-write/model_mutants.py
```

Python 3.12.3, capstone 5.0.7, `tools/x86_115.py` (`load_image` refuses any file but the pinned
#115 binary), Rust 1.95.0. `emulate.py --write` regenerates `vectors.tsv`. Raw output:
`offline.log`. No node process is executed.

## Method

`emulate.py` builds the oracle record, its 0x60-byte rows, the three input lists, the guard
configuration, the perp metadata and the caller's message Vec in interpreter memory and runs
0x2d193f0 from entry to return. Live from #115 bytes: 0x2d193f0, 0x38bb330, the f64 round
0x63efe40 (slot 0x64e1890), the ring search 0x24c5280, the B-tree key search 0x1d66a60 and the set
drop 0x2478180. Hooked with a recorded contract: the price computation 0x38b97a0 (slot 0x64e8088;
returns the vector's price and checks its argument block), the batch pass 0x38bb870 (slot
0x64e8080; returns the vector's held-key set), the slot +0x40 pass 0x38ba5d0 (slot 0x64e80a0;
counted), `fmt::format` 0x141e3a0 (slot 0x64df6e8; template and argument values recorded),
0x162a290 (counted), allocator calls, and the two panic entries (Location decoded). Each row of
`vectors.tsv` records the final price and whether the stamp was written for every slot, the
formatter arguments as f64 bits, the issue window at oracle +0x198/+0x1a4, the 0x162a290 call and
any panic. `src/clearinghouse/tests/oracle_write_115.rs` rebuilds each row as model input.

## Evidence

**Slots.** Update word +0x38 points to three 24-byte Vecs of `(asset, px)`. List `k` is tagged
`k` (stack bytes 0x160..0x162 = 0, 1, 2) and writes slot `k`: row `+0x20*k` gets the price and
`+0x20*k+0x10..+0x1c` the update's 12-byte stamp (words +0x68, +0x6c, +0x70; store at
0x2d1a024..0x2d1a039). The row index is `asset % 10000`; an index at or beyond the row count is
skipped without a panic. So the slot at +0x00 is written by kind 0, +0x20 by kind 1 and +0x40 by
kind 2; with the native label order `Spot`, `Mark`, `ExternalPerp`
([price-retention messages](../RE-007-node115-price-retention-messages/README.md)) the margin and
liquidation reads of +0x20 ([row census](../RE-007-i3916-risk-oracle-row-census/README.md)) are
reads of the kind-1 (mark) slot, and the price-band gate's +0x00 is the kind-0 slot.

**Per entry**, in this order (vectors in parentheses):

1. Kind 1 entries whose asset is a key of the map at oracle +0x130 are skipped (`override-*`).
2. With no guard configuration (`[update+0x40] == i64::MIN`) the batch pass runs first; an entry
   whose `(kind, asset)` is in its result only gets the stamp (`held`, `held-other-kind`), and
   every other entry stores the computed price unchecked: no band, no clamp, no metadata check
   (`write-absent-*`, `mark-absent-p1500`, `meta-short-absent`, `dex-mismatch-absent`).
3. Otherwise, unless the asset is in the set at config +0xb0 (an `Option` whose `None` is
   `i64::MIN + 1` at +0x90; `noexempt-listed`, `exempt-*`), the computed price must satisfy
   `!(F < new/daily) && !(new/daily < 1/F)` with `F` the word at config +0xf8 and `daily` the
   slot's word +0x08 (0x2d199e3..0x2d19a6c; inclusive edges and NaN passes: `band-*`,
   `daily0-*`, `factor*`). A failure formats `Price moved too far asset= kind= previous_price=
   new_price= daily_price=` (template 0x436aa3) and keeps the previous price, stamp refreshed.
4. The asset must belong to the metadata: `asset / 10000 == meta+0x50` and
   `asset % 10000 < meta.len`, else panic `l1/src/perp_meta.rs:163:38` (`meta-short-checked`,
   `dex-mismatch-checked`).
5. Kind 1 only: `delta = new/previous + (-1.0)`; when `0.010000000000001 >= |delta|` (rodata
   0x458d10) the new price is stored. Otherwise a finite `delta` is clamped to [-0.01, 0.01]
   (0x458e60, 0x458e48), the stored price is `max(1, round((delta + 1) * previous) as u64)` with
   round half away from zero (0x63efe40, checked on 18 edge cases) and a saturating conversion,
   and `Price moved too far, new price is clamped ...` (0x438d39) is formatted (`mark-clamp-*`,
   `mark-prev0*`, `mark-prev-max`, `mark-round-*`, `dup-mark`). Kinds 0 and 2 store the new
   price (`band-k0-*`, `band-k2-*`).

Formatter prices are `raw as f64 / 10^(6 - szDecimals)` (szDecimals is byte +0x1d of the
32-byte metadata entry; above 6 panics `perp_meta.rs:287:28`, `sz7-far`; only reached on a message
path, `sz7-quiet`). Message asset ids are the id itself up to 9999, `id + 100000` up to
99,899,999 (`dex1`: 10003 -> 110003), else `u32::MAX`.

**After the loop**: 0x38ba5d0 is called with the oracle and the mode byte (update +0x74); then
0x38bb330 writes, for each `(asset, px)` of the map at oracle +0x130 in key order with an index
below the row count, slot 1's price and stamp, and only then checks the metadata (panics 163 and
287 come after the write: `override-meta-short`, `override-dex-mismatch`, `override-sz7`,
`override-dex1`). Finally, if the caller's message Vec is empty, word 0 of +0x198 and of +0x1a4 is
set to 0; if it is not empty and the guard is absent, +0x198 is set to the stamp when its word 0
is 0, +0x1a4 is set to the stamp, and 0x162a290 is called (`window-*`).

**Twin.** 0x5180e40 (callers 0x5aeb8e0 and 0x5aebac0) calls the same oracle slots
(0x64e8080, 0x64e80a0, 0x64e80a8) and reaches the same computation 0x38b97a0, but has its own copies of the ring search
(0x57f47c0, 0x57fb910, 289 B each) and of the set drop (0x51b50f0, 849 B) and inlines the key
search. Run live with those copies, it gives all 99 rows identical to 0x2d193f0.

**Mutation controls** (`emulate.py --self-test`, edits of the #115 code in the interpreter's
copy, each changes at least one row): `minsd` -> `maxsd` at 0x2d19b60 (19 rows), the kind compare
at 0x2d19aa7 set to 2 (20), the band mask compare at 0x2d19a69 set to 1 (65), the stamp store
offset at 0x2d1a032 (94), the override kind compare at 0x2d1967f (3), the rows bound `jae` -> `jb`
at 0x2d1976b (97), the minimum-of-one compare at 0x2d19c15 (1), and the band failure storing the
new price at 0x2d19df7 (18); in the twin, the rows bound `jae` at 0x51811b6 (97) and the clamp
kind compare at 0x5181541 (20).

## Implementation and comparison

`src/clearinghouse/src/oracle_write.rs` (new module `clearinghouse::oracle_write`): `write_prices`
applies one update to the rows, with the computation 0x38b97a0 as a closure and the batch result
as `Guard::Absent { held }`; `within_daily_band`, `clamp_mark` and `display_asset` are the
checks above. `tests/oracle_write_115.rs` replays all 99 rows (statuses, every slot's price and
stamp, every formatter argument by f64 bits, the issue window and the 0x162a290 call) and checks
band and clamp edges directly. `model_mutants.py` applies 15 edits to the model (band bounds,
clamp limit and bounds, floor of one, kind, far-path store, exempt set, held set, override skip,
override check order, window rules, display id, scale index); each fails the replay.

## Results and limitations

- Behaviour-relevant result: a kind-1 (mark) price moves at most 1% per update when the guard
  configuration is present, and any price outside `[daily/F, daily*F]` is not stored at all (only
  the stamp is refreshed). Without the configuration prices are stored unchecked. Because
  margin and liquidation read +0x20, they see the clamped kind-1 price.
- The `exchange` model's `perp_price_allowed` calls +0x20 `oracle_prices` and +0x00
  `reference_prices`; by this loop +0x20 is the kind-1 slot and +0x00 the kind-0 slot
  (`exchange::oracle_refresh::PerpPrices` already names them `mark` and `oracle`). Behaviour is
  unaffected; no rename is made here.
- Hooked, not modelled: the price computation 0x38b97a0 (1,940 B; the model takes its result),
  the batch pass 0x38bb870 (its result set is an input; see
  [RE-007-risk-oracle-batch](../RE-007-risk-oracle-batch/README.md)), the slot +0x40 pass
  0x38ba5d0, 0x162a290 and the formatted text.
- Who writes slot word +0x08 (`daily`) and what sets the guard configuration and the override map
  is not established here. Names (`daily`, guard, exempt, override, Mark) are inferences from the
  message text and label order.
- Every B-tree built here is a single leaf (at most 11 keys); the held set is built only as a
  B-tree, the override and exempt maps in both ring and B-tree form.
