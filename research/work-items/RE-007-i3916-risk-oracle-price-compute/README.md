# RE-007: the #115 oracle price computation 0x38b97a0 (median of submitted, book and extra price)

- Component ID: risk (task RE-007, acceptance issue #3916; the per-entry price of the
  `l1/src/clearinghouse/oracle/oracle.rs` update path).
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: repository base 95b4dd9d4d; no reference source used, nothing copied.
- Claim status: observation (104 vectors interpreted on the #115 bytes of 0x38b97a0 and its
  lookup, median, collector and round callees, with 13 instruction mutation controls) and
  implementation (`clearinghouse::oracle_compute`, which reproduces all 104 rows; 18 model
  mutants each fail the replay). Names are inferences; the unknowns are listed at the end.
- Scope: 0x38b97a0 (1,940 B, complete FDE [0x38b97a0, 0x38b9f34)) from entry to return. It is
  the computation that the [price write loop](../RE-007-i3916-risk-oracle-price-write/README.md)
  hooked. No byte window is registered and no gate changes.

## Reproduce

```sh
python3 research/work-items/RE-007-i3916-risk-oracle-price-compute/verify.py
cargo test --offline --locked --manifest-path src/clearinghouse/Cargo.toml --test oracle_compute_115
python3 research/work-items/RE-007-i3916-risk-oracle-price-compute/model_mutants.py
```

Python 3.12.3, capstone 5.0.7, `tools/x86_115.py` (`load_image` refuses any file but the pinned
#115 binary), Rust 1.95.0. `emulate.py --write` regenerates `vectors.tsv`. Raw output:
`offline.log`. No node process is executed.

## Method

0x38b97a0 is reached only through slot 0x64e8088, from 0x2d198ac in the write loop 0x2d193f0 and
0x5181364 in its twin 0x5180e40 (no other reference to the slot or the function). The caller
passes a block: +0x00 asset, +0x08 price, +0x10 oracle +0x18, +0x18 the books Vec (update word
+0x50), +0x20 perp metadata, +0x28 oracle +0xb0, +0x30 oracle +0x150, byte +0x38 the update's
mode byte (+0x74), byte +0x39 the list index `kind` (0, 1, 2 = Spot, Mark, ExternalPerp).

`emulate.py` builds that block, the oracle maps (ring and B-tree forms), the books Vec and the
metadata in interpreter memory and runs 0x38b97a0 from entry to return. Live from #115 bytes:
0x38b97a0, the 16-byte-key lookups 0x3cc68e0 and 0x3cc6240 with their ring (0x455bfa0,
0x4558710) and B-tree (0x35bde50, 0x35bf030) searches, the premium ring search 0x455cc40, the set
ring search 0x45547e0, the f64 round 0x63efe40 (slot 0x64e1890), 0x3dbb010 (slice to Vec), the
median 0x452aec0 and the collector 0x3d6f370. Hooked with a recorded contract: the book price
0x38d26a0 (slot 0x64e4e78; returns the vector's price and checks the row pointer is books +
0x120 * index), 0x3671530 (slot 0x64e8cd0; arguments recorded), the allocator, Vec grow 0x43bbcd0,
libc memcpy and the two panic entries (Location decoded). The interpreter poisons every xmm
register after a hooked call, so the unchanged results also show the caller never reads
0x3671530's f64 result. The run also checks that the oracle record is not written.

## Evidence

**Configuration.** The key `(tag 1, kind, asset)` is looked up in the map at oracle +0x58
(0x3cc68e0; 40-byte values). A hit overrides the default record at oracle +0x78 field by field:
`Option<u64>` at value +0x00 (word +0x78), `Option<f64>` at +0x10 (+0x80), byte +0x20 (+0x89)
and +0x21 (+0x8a) unless 2, and the mode byte +0x22 (+0x88) unless 3 (0x38b9816..0x38b9882;
`ovr-*`, `omode*`). Keys are ordered by tag, asset, kind (0x35bde50).

**Mode** (0x38b9884..0x38b98a3): 0 computes a median; 1 runs every step below and returns the
input price; any other value returns the input price at once, without the book row or any check
(`dmode*`, `omode*`, `books-short-mode2`).

**Book price.** Row `asset % 10000` of the books Vec must exist, else panic
`l1/src/books.rs:14:16` (`books-short`); 0x38d26a0 gives its price (described in
[RE-010-node115-reference-marks](../RE-010-node115-reference-marks/README.md)).

**Kind 0 premium scaling** (0x38b9932..0x38b9c4a; skipped for kinds 1 and 2,
`prem-kind*-ignored`). The asset's 48-byte value in the map at oracle +0xb0 gives
`premium = num / den` when `samples as f64 >= window` (+0x18 vs +0x10), `num` and `den` are
finite, `|den| >= 1e-15` and the quotient is finite; otherwise, or without an entry, 0
(`prem-few`, `prem-window-edge`, `prem-den-*`, `prem-num-*`, `prem-quot-inf`, `prem-missing`).
Then the metadata must hold the asset (`asset / 10000 == meta+0x50`, `asset % 10000 <
meta.len`), else panic `l1/src/perp_meta.rs:163:38` (`meta-short-k0`, `dex-mismatch-k0`; kinds
1 and 2 never check it). With `r = clamp(premium, -1, 1)`, `q = -r / (1 + r)`, or 0 when
`|1 + r| < 1e-15` or `q` is not finite. When `|q| < 0.5` the book price becomes
`max(1, round((q + 1) * book))`, rounded half away from zero, floored at 0 and saturated at
`u64::MAX`; so `book / (1 + r)` for `r` in about `(-1/3, 1)`, and the raw book price for
`r >= 1` or `r < -1/3` (`prem-*`). At `r = -1` the offset is 0 and the book price is kept
through the scaling path (`prem--1.0`); at `r = -1/3` rounding puts `|q|` just under 0.5, so
it is applied (`prem--0.3333333333333333`).

**Candidates** (0x38b9c4f..0x38b9cdd): `[px, book]`, plus the word at value +0x30 of the key in
the map at oracle +0x18 when it is nonzero (`extra-*`).

**Discarded work.** 0x3671530 is called with the mode byte, the key, the metadata, the merged
24-byte configuration and 1 (`side` column); its result is not used. Mode byte 2 with an asset
other than 125 and 135 builds and drops a Vec of the nonzero `px` and extra word (0x3d6f370;
`mbyte*`). Kind 2 searches the set at oracle +0x150; both outcomes continue at 0x38b9ced
(`set-*`).

**Result.** Mode 0 returns the unsigned median of the candidates (sorted; the floor midpoint of
the central pair for two, computed without overflow: `median-*`), or the book price when that
median is 0 (`median-0-1`, `extra-zero-median`). Mode 1 returns the input price.

**Mutation controls** (`emulate.py --self-test`, edits of the #115 code in the interpreter's
copy, each changes at least one row): the override mode sentinel at 0x38b981d (7 rows), the
mode-1 compare at 0x38b988f (16), the kind-0 switch at 0x38b991e (89), the sample-count `ja`
at 0x38b9a75 (1), the clamp `maxsd` at 0x38b9b04 (18), the negation at 0x38b9b4c (17), the 0.5
limit `jbe` at 0x38b9b95 (3), the floor of one at 0x38b9c45 (1), the extra-word test at
0x38b9cb8 (15), the 135 exception at 0x38b9d15 (1), the zero-median fallback at 0x38b9dda (74),
the book row bound at 0x38b9900 (95) and the metadata dex compare at 0x38b9aea (36).

## Implementation and comparison

`src/clearinghouse/src/oracle_compute.rs` (new module `clearinghouse::oracle_compute`):
`ConfigOverride::merge`, `premium_ratio`, `premium_offset`, `scale_book_price`, `median_u64`
and `compute_price`, with 0x38d26a0 as a closure. `tests/oracle_compute_115.rs` replays all 104
rows (result or panic, the book row passed to 0x38d26a0, every 0x3671530 argument including
the configuration's f64 bits, and whether the median, collector and round ran) and checks the
premium and median edges directly. `model_mutants.py` applies 18 edits to the model (each
sentinel, mode 1, window and denominator limits, clamp, sign, 0.5 limit, floor, rounding,
kind switch, metadata check, zero extra, the 135 exception, the zero-median fallback, the even
median and the panic order); each fails the replay.

## Results and limitations

- Behaviour-relevant result: in mode 0 the price the write loop stores (and, for kind 1 with the
  guard configuration present, then clamps to 1% per update) is the median of the submitted price, the local book price and an
  optional third price; for Spot entries the book price is first divided by `1 + premium`.
  Mode 1 passes the submitted price through.
- Hooked, not modelled: 0x38d26a0 (its result is an input) and 0x3671530 (its arguments are
  checked, its result is unused; whether it can panic is not established).
- Not established: who writes the configuration map (+0x58), its defaults (+0x78), the
  extra-word map (+0x18), the premium map (+0xb0, compare the premium window in RE-010) and the
  kind-2 set (+0x150); what the configuration word, f64 and bytes +0x20/+0x21 mean (they only
  reach 0x3671530); and the meaning of mode byte 2. Names (`premium`, `extra`, mode) are
  inferences.
- Every B-tree built here is a single leaf (at most 11 keys); ring and tree forms are both run
  for the configuration, extra-word and premium maps and the kind-2 set. Medians of more than
  three values (and the 0x36eeba0 sort used from 21 values) are not reachable from this caller.
