# RE-004: Which daily volume lane does node #115 credit to the maker of a fill?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `aceca269efdf7b894a058ddeac72d6fde1fe9584` at packet start.
- Claim status: **observation** for the instruction bytes, FDE extents, RELA slot targets and every
  interpreted output listed below; **inference** for the names maker, taker and total volume;
  **unresolved** items are listed under Results.
- Scope included: the perp volume writer `0x44896f0..0x448a362` from entry to return on the
  fee-record kind 2 path, for a plain DEX and a HIP-3 non-growth DEX; the 14-day readers
  `0x3674670` and `0x5b015a0` on the windows it writes; the perp fee pass `0x44859a0` from entry
  to its quote call `0x4485d69`; the spot fee pass `0x3c0e500` from entry to its first spot quote
  call. Byte facts for the rate choice in `0x3c15ba0` and `0x3c16680`, the spot writer
  `0x3c10000` and the spot reader `0x5b012a0`.
- Scope excluded: the callers of the four entry points; settlement (fee-record kinds 0 and 1);
  the HIP-3 growth path; date rows that are not yet present (`0x4548860` insertion) and B-tree
  windows; the bodies of the user-map hash, find and entry functions and of the day helper
  `0x16290d0` (hooked boundaries); interpretation of `0x3c10000`, which
  `RE-004-fee-active-scaling-rust-115/fill-volume` replays.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

`src/node115-fees/src/selection.rs` said that the lane the fill path credits to makers was not
established. The selection reads lane 0 alone for the MM rows and the sum of lanes 0 and 1 for
the VIP rows, so the meaning of lane 0 decides who can reach an MM rate.

## Reproduce

From the repository root, with Python 3.12 and the pinned artifact:

```sh
python3 research/work-items/RE-004-node115-volume-maker-lane-115/verify.py
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test tier_selection
(cd research/work-items/RE-004-node115-volume-maker-lane-115 && sha256sum -c MANIFEST.sha256)
```

`verify.py` uses the standard library and `tools/x86_115.py` (SHA-256 `9bcfa733...346a0f`). It
reads the ELF bytes and never executes the binary. It runs in about 2 s. `--write` regenerates
`cases.tsv`, which the Rust test reads; without it the file must equal the regenerated text.

## Evidence

### Interpreted observations

**Perp volume writer `0x44896f0`** (`rdi` DEX, `rsi` fill, `edx` side). There are 12 runs:
side 0 and 1, fill marker byte `+0x274` of 0, 1 and 255, and DEX `+0x378` either `i64::MIN`
(plain) or 0 with `+0x408` not `i64::MIN + 1` (HIP-3 non-growth). Both fee records have kind 2
at side `+0x30`, so `0x4489b38` skips settlement. The user map is served by hooks that check
their arguments. The hash `0x4717440` receives the keys at DEX `+0x98`/`+0xa0` and the 20 bytes
at fill `+0xf8 + 0x120 * side`. The find `0x3ee6740` receives DEX `+0x78` and the same key. The
entry `0x4717ed0` receives an occupied entry of the DEX `+0x60` map. The window code
(`0x3cd6230`, `0x4551c20`, `0x3f18230`, `0x3cd2dd0`, `0x3f163b0`) runs as target code on wrapped
deques that hold the fill date. A row is 24 bytes: the date, lane 0 at `+0x08` and lane 1 at
`+0x10`. Every run does the following:

- It adds the amount A to lane `(marker == side)` of the fill date row in the map value's window
  at `+0x28`. No other row, and no window header word, changes. Marker 255 credits lane 0 on both
  sides.
- It adds A, B and C to value `+0x50`, `+0x58` and `+0x60`.
- Only the side 1 call adds (A, B) to the DEX aggregate window at `+0x2f8` (`0x448a148`).
- For notional 123,456,789,000 and DEX `+0x4e0` = 0.75, the plain DEX gives A = B = 9,259,259
  and C = 0. The HIP-3 non-growth DEX gives A = C = 925,925 and B = 9,259,259. These equal
  `floor(floor(n * s) * r) / 10,000` with s = 1.0 or 0.1 (`0x4592b0`, `0x4593e0`) for A,
  `floor(n * r) / 10,000` for B, and s = 0 or `min(5.0, 1.0) * 0.1` (`0x4593d0`) for C.
- On the windows just written, `0x3674670` (user window) and `0x5b015a0` (DEX, with `0x57f8750`)
  run for 14 days back from the fill date + 1. The day slot `0x64e0aa0` is RELA `0x16290d0` and
  is hooked as integer subtraction. They return (sum of lane 0, sum of lane 1) of the user rows
  and the sum of the aggregate rows' lane 0 only.

**Perp fee pass `0x44859a0`** (`rdi` DEX, `esi` mode, `rdx` fill, `rcx` tracker). There are 6
runs. The quote input at the `0x4485d69` call holds the user at fill `+0xf8 + 0x120 * side` in
`+0x28` and the cross flag `(side == marker)` in `+0x3c`. Marker 255 gives 0 on both sides. Side
1 is reached when the special-user slot `0x64e5ae8` claims the side 0 user. Side 0 then goes
through the position update `0x4472010`, which is hooked: it receives user 0 and `+size` and
returns status `0x1a2`.

**Spot fee pass `0x3c0e500`** (`rdi` state, `esi` mode, `edx` side, `rcx` fill). There are 6
runs. The input of the first `0x3c11de0` call holds the user at fill `+0x100 + 0x128 * side` in
`+0x20`. Its flag `+0x35` is the marker (`+0x284`) for side 1 and the marker xor 1 for side 0.
That is 1 exactly when marker == side, for markers 0 and 1. Marker 255 gives 254 and 255.

### Byte observations

There are 114 byte facts, 16 FDE extents and 13 slot call sites, all checked by `verify.py`:

- **Perp rate.** In `0x3c15ba0`, `cmpb $0,0x3c(%r15)` at `0x3c15ce9` keeps lane 0 of the rate
  pair. The pair comes from record `+0x08` (`0x3c15c77`) or tracker `+0x68` (`0x3c15cdd`).
  Otherwise `unpckhpd` at `0x3c15cf0` takes lane 1 (`+0x10`/`+0x70`).
  `RE-010-node115-netting-fees/quotes.py` interprets this.
- **Spot rate.** `0x3c11de0` copies input `+0x35` to `+0x44` of the `0x3c16680` input
  (`0x3c11df9`, `0x3c11f8b`). On its default path, `0x3c16680` takes tracker `+0x78` (spot cross)
  when that byte is nonzero and `+0x80` (spot add) otherwise (`cmovne` at `0x3c167e1`).
- **Spot writer.** `0x3c10000` picks the selected user at fill `+0x100` or `+0x228` by the
  selector (`0x3c10c1f`, `0x3c10e22`). The selected user's lane is `sete(marker == selector)`
  (`0x3c10c43`, `0x3c10e5c`) and the peer's is `setne` (`0x3c10e64`). The scaled amount goes to
  that lane of the row window at `+0x20` (`0x3c10f78..0x3c10fa5`). The aggregate at `+0x4d0` gets
  (scaled, raw) (`0x3c110ae..0x3c110fb`). `RE-004-fee-active-scaling-rust-115/fill-volume`
  replays this path.
- **Exchange readers.** `0x5b015a0` reads the DEX window at `+0x2f8` and `0x5b012a0` reads the
  window at `+0x4d0`. Both sum only row `+0x08`, which is lane 0 (`0x5b017cd`, `0x5b014cd`;
  B-tree value word 0 at `0x5b016c0`, `0x5b013c0`).
- **Uninterpreted paths.** A decode of all 680 instructions of `0x44896f0` finds three stores
  that overlap its side slot `rsp+0x2c` or marker slot `rsp+0x58`: `0x4489733`, `0x4489b2c` and
  `0x4489fa4`. The last one is in the set loop `0x4489f5a..0x448a034`. That loop follows the lane
  write, and no jump from outside enters it. So the lane does not depend on the settlement or
  growth paths that are not interpreted.
- **Callers.** These go through GOT slots (RELATIVE):
  - `0x44896f0` through `0x64e5b40` (`0x2419ee5`, `0x593ae60`, `0x593b9b0`).
  - `0x44859a0` through `0x64e5ab0` (`0x23ed1bb`, `0x447bfde`, `0x5903192`, `0x590aef2`).
  - `0x3c0e500` through `0x64e5b58`, then `0x3c10000` through `0x64e5b60`. The same three
    functions make both calls, in that order (`0x241a9c0`/`0x241abca`,
    `0x593c428`/`0x593c633`, `0x593d0b8`/`0x593d2c3`).

Ten one-byte mutations are each detected:

- writer `sete` to `setne` (`0x4489ecd`);
- writer marker read from `+0x275` (`0x4489b28`);
- aggregate added on side 0 (`0x448a14c`);
- pair pointer at row `+0x10` (`0x3f182e9`);
- user reader taking lane 0 from `+0x10` (`0x367498c`);
- exchange reader summing lane 1 (`0x5b017d1`);
- perp cross flag `setne` (`0x4485b72`);
- perp marker read from `+0x275` (`0x44859ec`);
- spot side 0 flag without the xor (`0x3c0e6d6`);
- spot side 1 flag read from `+0x285` (`0x3c0e53f`).

### Inferences

- A fill side's daily volume goes to lane 1 exactly when the fee pass quotes that side with the
  cross flag. It goes to lane 0 when the side is quoted at the add rate. This holds for perps on
  every marker, and for spot on markers 0 and 1.
- The schema names are `cross`/`add` and `struct MmFees` with `maker_fraction_cutoff` and `add`
  (RE-004-node115-fee-tiers-discounts). With those names, lane 0 is the maker volume and lane 1
  the taker volume. The fill marker is the taker's side index.
- The MM scan (`0x54c349a`, `selection::mm_index`) compares the user's lane 0 with the cutoff
  times the exchange-wide lane. `0x54c7ce0..0x54c7dff` builds that lane from `0x5b012a0` and
  `0x5b015a0`, which is aggregate lane 0. Only the side 1 call adds a fill's amount to aggregate
  lane 0, so a fill whose writer runs for both sides counts once there. So
  `maker_fraction_cutoff` is a maker share of the exchange's total volume, counted in the
  writers' units.

## Implementation and comparison

`src/node115-fees/src/selection.rs` adds `credited_lane(side, marker)`. It labels the lanes in the
module documentation, in `mm_index` and in `select_state`. `tiers.rs` labels the `lanes` and
`exchange_lane0` inputs of `FeeSchedule::select_state`.

The new test `volume_lanes_follow_the_interpreted_fill_writers` in `tests/tier_selection.rs`
reads `cases.tsv` and checks four things:

- Each writer row moves only lane `credited_lane(side, marker)`.
- `rolling_window` over the replayed windows equals the interpreted `0x3674670` and `0x5b015a0`
  results.
- On side 1, the aggregate lane 0 gets the user's amount.
- Each perp quote has the cross flag exactly when the credited lane is 1. Each spot quote does
  too for markers 0 and 1.

The mutants `marker != side`, `side == 1` and `marker == 1` each fail it.

## Results and limitations

| Measure | Value |
| --- | --- |
| Cases | 24: 12 writer, 6 perp quote, 6 spot quote |
| Interpreted instructions | `0x44896f0` 297, `0x44859a0` 145, `0x3c0e500` 68, `0x3cd6230` 48, `0x4551c20` 55, `0x3f18230` 27, `0x3cd2dd0` 48, `0x3f163b0` 27, `0x3674670` 88, `0x5b015a0` 80, `0x57f8750` 44 |
| Static checks | 114 byte facts, 16 FDEs, 13 slot call sites, 680 decoded writer instructions |
| Controls | 10 of 10 detected |
| `outputs_sha256` | `e65ecd620c241cf4526e25460f9ba2d1c21fc803d3febc8912920ce185623a13` |
| `cases.tsv` SHA-256 | `f1fddad22949a8d8ef091e6f47431d4bd714e10f3d4259fb9c97c798d5d6a36a` |
| Rust | `tier_selection` 16/16; `node115-fees` 111/111 |

No progress gate is requested. This is not a binary-equivalence claim.

Unresolved:

- The callers were not interpreted, so it is not shown that every caller of `0x44896f0` calls it
  for both sides of the fills that `0x44859a0` quoted. The link used here is the fill layout that
  both functions read: marker `+0x274`, users at `+0xf8`/`+0x218`, fee record at side `+0x30`.
- What spot fills carry in `+0x284` is not known. Outside 0 and 1, the spot flag and the spot lane
  disagree.
- The units of DEX `+0x4e0` are not known; action-dispatch names it `price`. The meaning of map
  value `+0x50..+0x68` is also not known.

Next question: do `0x2419810` and `0x241a3c0` call the writers once per side for each fill, and
where are `+0x274` and `+0x284` written?
