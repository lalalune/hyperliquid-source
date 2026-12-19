# RE-004: How does the node #115 perp volume writer scale a fill on the HIP-3 scale table path?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `77f62e5459b6989bf37c4b861b6cddb71f7d6c6f` at packet start.
- Claim status: **observation** for the instruction bytes, FDE extents and every interpreted
  output below; **inference** for the names (scale table, scale, tag, growth); **unresolved**
  items are listed under Results.
- Scope included: the scale choice of the perp volume writer `0x44896f0..0x448a362` when DEX
  `+0x378` is not `i64::MIN` and DEX `+0x408` is `i64::MIN + 1` (`0x448977b..0x44897ee`,
  `0x448a034..0x448a0ce`, `0x448a1c7..0x448a1ed`), with the SipHash digest `0x47172c0` (and its
  writer `0x45927a0`) and the table probe `0x3ed2910` run as target code. The issue lists this
  as "the HIP-3 growth path" that `RE-004-node115-volume-maker-lane-115` did not interpret.
- Scope excluded: settlement (fee-record kinds 0 and 1), the window shapes (missing date rows,
  B-tree windows), the user-set loop `0x4489f5a`, amounts outside the range where no clamp
  applies, and who writes the table.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

## Reproduce

From the repository root, with Python 3.12 and the pinned artifact:

```sh
python3 research/work-items/RE-004-i3913-volume-writer-scale-table/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test scale_table_emulation --test base_fee_cap
(cd research/work-items/RE-004-i3913-volume-writer-scale-table && sha256sum -c MANIFEST.sha256)
```

`verify.py` uses the standard library, `tools/x86_115.py` and the `Writer` fixture of
`../RE-004-node115-volume-maker-lane-115/verify.py`. It reads the ELF bytes and never executes the
binary. It runs in a few seconds. `--write` regenerates `vectors.tsv`, which the Rust test reads;
without it the file must equal the regenerated text. [offline.log](offline.log) holds both
outputs.

## Evidence

### Interpreted observations

The writer runs from entry to return on side 1, marker 0, fee-record kind 2, with the user map,
window code and readers of the lane packet (date row present). DEX `+0x378` = 0, `+0x408` =
`i64::MIN + 1`, notional 123,456,789,000, DEX `+0x4e0` = 0.75, fill asset (`+0x248`) 7. The
table at DEX `+0x3c0` has an entry vector (`+0x3c8` pointer, `+0x3d0` length, 48-byte entries:
scale f64 `+0x00`, tag byte `+0x08`, hash `+0x20`, asset `+0x28`) and an 8-bucket hashbrown index
(`+0x3d8` control bytes with index slots below them, `+0x3e0` mask 7) with SipHash keys at
`+0x3f8`/`+0x400`. For three or more entries the slots are placed from the hash that `0x47172c0`
returns for each asset, so the probe `0x3ed2910` finds them only if the writer hashes the asset
value with those keys. Entry bytes `+0x09..+0x20` hold 0xEE.

There are 15 cases ([vectors.tsv](vectors.tsv)); each gives the (`+0x50`, `+0x58`, `+0x60`) delta
(A, B, C) of the user's map value. In all of them B = 9,259,259 = floor(n * 0.75) / 10,000, lane
0 of the date row and aggregate lane 0 get A, and aggregate lane 1 gets B. With
`amount(s) = floor(floor(n * s) * 0.75) / 10,000`, A = amount(sA) and C = amount(sC) where:

| Table state for asset 7 | Cases | sA | sC |
| --- | --- | --- | --- |
| no entries; one entry for asset 3; three entries without asset 7 | 3 | 1.0 | 1.0 |
| entry tag 1 or 2, scale v | 6 | 1.0 | `minsd(v, 1.0)` |
| entry tag 0, scale v | 4 | 0.1 | `minsd(v, 1.0)` * 0.1 |
| entry tag 3, any scale | 2 | 1.0 | 0 |

`minsd` returns 1.0 for v = NaN (case `one tag 1 scale NaN`: C = 9,259,259). v = -0.5 gives a
negative product, which becomes C = 0. One entry is compared directly against the asset at entry
`+0x28` (`0x44897b3`); two or more go through the digest and the probe, which returns the index
slot below the matching control byte. The absent case leaves the probe on an empty control byte
and takes `0x448a1c7` (scale 1.0, tag register unchanged at 1).

### Byte observations

40 byte facts and 4 FDE extents (`0x44896f0..0x448a362`, `0x47172c0..0x4717433`,
`0x45927a0..0x4592977`, `0x3ed2910..0x3ed2a04`) are checked by `verify.py`, among them:

- `0x4489764` `cmp 0x378(%rdi),%rax` with `jno`: 0 minus the word overflows only for `i64::MIN`.
- `0x448977f` `cmp %rax,0x408(%r13)` against `i64::MIN + 1`; `jne 0x44897c0` takes the fixed
  scale 5.0 (`0x4593d0`) with tag register 0.
- `0x4489792` `movb $1,%r13b` and `0x448a0ad` `movzbl 0x8(%rax,%rdx),%r13d`: the tag becomes the
  register that `0x44897da` tests before the 0.1 (`0x4593e0`) multiplication at `0x44897e7`.
- `0x448a0b3` `cmpb $3,%r13b`; `0x448a0c5` `xorpd %xmm5,%xmm5` for tag 3.
- `0x448a1e3` `movsd (%rax,%rdx),%xmm5`: the entry scale, then `minsd` with 1.0 at `0x44897d6`.
- `0x448a045`/`0x448a04c` the SipHash keys, `0x3ed2917..0x3ed292a` the probe's fields
  (`+0x8`, `+0x10`, `+0x18`, `+0x20` of DEX `+0x3c0`), `0x3ed2993` its key compare at entry
  `+0x28`.

Eight one-byte mutations are each detected: the `i64::MIN + 1` test inverted (`0x4489786`), the
one-entry key read from `+0x20` (`0x44897b6`), `minsd` changed to `maxsd` (`0x44897d8`), the 0.1
factor applied to nonzero tags (`0x44897dd`), the tag read from `+0x09` (`0x448a0b2`), tag 2
instead of tag 3 (`0x448a0b6`), the probe control byte from `hash >> 56` (`0x3ed2925`) and the
probe comparing entry `+0x20` (`0x3ed2997`).

### Inferences

- The table is the per-asset `scale`/`growthMode` map named in `RE-005-node115-perp-wire` and
  `RE-005-i3912-pretty-vote-variants`; DEX `+0x408` = `i64::MIN + 1` selects it. Which tag value
  is which `growthMode` name is not established here.
- `src/exchange/src/perp_match_fees.rs` already returns `(5.0, 0)` without a table and `(1.0, 1)`
  for an absent entry and uses 0.1 for tag 0 in A. That agrees with these cases. C is not used
  there.

## Implementation and comparison

`src/node115-fees/src/credit.rs` had one growth arm: `compute_fill_fee_triple(n, r, true, true,
s)` gave sA = 1.0 and sC = `s.min(1.0)` (or 1.0 without `s`). That matches absent entries and
tags 1 and 2. It had no arm for tag 0 (the case `one tag 0 scale 0.5` is (925,925, 9,259,259,
462,962) on #115; passing its scale as `Some(0.5)` gives (9,259,259, 9,259,259, 4,629,629)) or tag
3 (C = 0 on #115, 4,629,629 in the model). The change adds `FillScaleSource`,
`fill_scales` and `compute_fill_fee_triple_from`, which take the entry `(scale, tag)` and follow
the table above, and makes `compute_fill_fee_triple` delegate to them with tag 1. Its results
for existing callers (`src/hl-node/src/trades.rs`, `tests/base_fee_cap.rs`,
`RE-004-node115-part-fees-09-proof`) do not change.

`tests/scale_table_emulation.rs` reads `vectors.tsv` and checks:

- all 15 cases through `compute_fill_fee_triple_from`;
- that tags 0 to 3, an empty table and a table without the asset all occur;
- that the earlier signature still gives the absent, tag 1 and tag 2 cases, and that the fixed
  HIP-3 arm equals a (5.0, tag 0) entry, (925,925, 9,259,259, 925,925);
- four rule mutants (tag 3 like other tags, no 0.1 for tag 0, absent gives sC 0, no cap at 1.0),
  each refuted by some case.

## Results and limitations

| Measure | Value |
| --- | --- |
| Cases | 15 (3 without entry for the asset, 12 with) |
| Interpreted instructions | `0x44896f0` 338 of 680, of which `0x448977b..0x44897ee` 23, `0x448a034..0x448a0ce` 28, `0x448a1c7..0x448a1ed` 6; `0x47172c0` 91; `0x45927a0` 56; `0x3ed2910` 56 |
| Static checks | 40 byte facts, 4 FDEs |
| Controls | 8 of 8 detected; 4 Rust rule mutants refuted |
| `outputs_sha256` | `087ac56ccb8ad7c2b2ca3daf9222efd4476bde2cbc4b9e0567f65b96cf8ddd7a` |
| `vectors.tsv` SHA-256 | `d5427b74c73e89d2db8b5a84d1cd08ac4e62f549c8ec0d67c551d54ca6aff55a` |
| Rust | `scale_table_emulation` 4/4, `base_fee_cap` 2/2 |

No progress gate is requested. This is not a binary-equivalence claim.

Unresolved:

- Tags above 3 were not run; by the bytes they follow tags 1 and 2.
- A table whose entry pointer is null with two or more entries (`0x448a09c`) and the index-bound
  panic (`0x448a08f`) were not run.
- Probe paths over more than one control group (more than 16 buckets) were not run.
- Who fills the table, and with which tag for which `growthMode`, is not shown.

Next question: the window shapes the lane packet also left out, that is, a missing fill-date row
(`0x4548860` insertion), the 64-row deque to B-tree conversion (`0x3880090`) and the tree
paths, interpreted on the user window `+0x28` and the aggregate window `+0x2f8`.
