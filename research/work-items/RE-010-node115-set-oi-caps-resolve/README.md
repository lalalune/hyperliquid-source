# RE-010 #3920: How does the #115 setOpenInterestCaps body turn each coin into an asset word, and what does it reject?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `73bdd8837b1cde7d0ae07b2dd5c836a5de0f17a1` (origin/main when the trace
  began). `src/dex-registry` is unchanged from there to `38ea2d5bebba9dffb179aef42ad7de3485052142`,
  where `replay.sh` reproduced `validation.txt` byte for byte. No reference source was used.
  Revised twice after review of `08278252b`, because the rejection order and the unsigned cap
  bound were stated but no record or test pinned them; the 30 original records are unchanged.
  At `4916578ffc202b9e182cf9fddaf99fa232eb3444` (`517d323ba`): four vectors on the length check
  and two Rust mutations. At `517d323baad9b9945a55b4601f8ef899fd04d963`: six vectors on the cap
  checks after the DEX and asset lookups and on caps of 2^63 and 2^64−1, one code control
  (`jae` → `jge`) and three Rust mutations. The ten vectors are the last six rows of the Evidence
  table.
  `replay.sh` reproduced the new `validation.txt` byte for byte there.
- Claim status:
  - Observation: the records in [`oracle.tsv`](oracle.tsv). Each one comes from
    running `0x2c4efa0`, the code it calls and then `0x2c44900` from their own
    bytes in `tools/x86_115.py`. The interpreter only reads the ELF; the
    captured node is never executed.
  - Inference: the container and callee role names in `verify.py`, and the
    reading of the clamp at `0x2c4f2b2..0x2c4f30b`, whose clamping branches no
    vector reaches.
  - The Rust method is independently written and only compared with the oracle.
- Scope included:
  - the coin conversion `0x2c4efa0`, called by the raw 7 (setOpenInterestCaps)
    body at `0x2c490a3`, on ring-form action maps;
  - its callees: the row lookup `0x446af70`, the asset lookup `0x421a8b0`, the
    current-OI value `0x4485840` on ring-form OI maps, the `:` searcher
    `0x43cd290` with memchr `0x16818b0`, and the result insert `0x2dbefa0` on
    ring-form results;
  - the hand-off to `0x2c44900` at `0x2c4912b`, run with the bodies of
    `RE-010-node115-set-oi-caps-apply`.
- Scope excluded:
  - `0x24a4e60` (the 10,000-entry bound) and B-tree action maps (`0x2448e50`);
  - results of 64 or more entries, which `0x2dbefa0` converts to a B-tree
    (`0x23b0ae0` at `0x2dbf17e`);
  - B-tree OI maps in `0x4485840`;
  - the writers of the OI ring at row +0xf0 and of the table word that
    `0x4485840` multiplies by;
  - any progress gate.

## Answer

The asset word is `10000 × w + i`, which confirms `pdi * 10000 + index` with
one refinement. `w` is the clearinghouse word at row +0x50, not the row's
position, and `i` is the index of the first asset whose whole name equals the
coin (`0x421a8b0`: `mov eax, 0x2710; mul [rcx+0x50]` at `0x421a8d4`). Rows
pushed by `0x38b4550`
have `w` equal to their position, because a push whose +0x50 differs from the
vector length returns 0x194 (`RE-010-node115-dex-disable-precedence/pair-commit`).
`AssetMetadata::register` keeps `i` below 10,000 (0x64). Under those two
invariants `asset / 10000` in `0x2c44900` selects the row the coin named, and
its out-of-range panic cannot be reached from this conversion. The `index-word`
decoy breaks the first invariant: a row at position 1 with word 7 resolves
`abc:Y` to 70001, and `0x2c44900` then panics on row 7 (unwrap of 0x156).

`0x2c4efa0(out, ctx, caps)` walks the action map in coin byte order. These
steps run for each entry, and the first failure ends the walk:

| step | code | effect |
| --- | --- | --- |
| coin length | `0x2c4f17c` | more than 100 bytes: 0x158 |
| DEX name | `0x2c4f1b7`, `0x43cd290` | the bytes before the first `:`; none: the empty name |
| row | `0x446af70` via GOT `0x64e6a68` (`0x2c4f20b`) | empty name: row 0, an unwrap panic on 0x156 when there are no rows; otherwise the first non-Main row whose schema name is equal; none: 0x156 |
| asset word | `0x421a8b0` via GOT `0x64e69b8` (`0x2c4f23c`) | `10000 × [row+0x50] + i`, with checked multiply and add (panics); no equal name: 0x68 with an owned copy of the coin |
| `None` cap | `0x2c4f25d` | no checks |
| cap bound | `0x2c4f267..0x2c4f274` | unsigned (`jae`): cap ≥ `0x0ccccccccccccccc`, including 2^63 and 2^64−1: 0x154 |
| minimum | `0x2c4f27a` | cap < 1,000,000: 0xf0 `Open interest cap too low` (`0x60e435`) |
| current OI | `0x4485840` via GOT `0x64e7ca0` (`0x2c4f28d`) | `None`: 0xf0 `Open interest cap must be at least half of the current open interest` (`0x60e3f1`) |
| half | `0x2c4f2a0..0x2c4f323` | limit = OI as f64 × 0.5 (`0x459490`), truncated; signed cap < limit: the same 0xf0 message |
| insert | `0x2dbefa0` (`0x2c4f340`) | `(asset, cap)` into the result map, in ascending asset order |

Success writes status 0x1a2 and the result container at out+8. The raw 7 body
passes that container to `0x2c44900`.

The order is the one in the table, and entries are checked one at a time.
Records where two steps fail at once show it: a 101-byte coin gives 0x158 with
an unknown DEX (with or without a cap) and with no `:` (Main, no such asset);
an unknown DEX gives 0x156 and an unknown coin 0x68 with a cap below the
minimum or at the bound; and a low cap on the first entry gives 0xf0 before
the 101-byte second coin is looked at.

- **Prefix.** `:X` and the empty coin select Main and then fail the asset
  lookup (0x68). `abc:X:Y` selects `abc` and fails it, because the whole coin is
  compared.
- **Rounding.** The half is taken in f64. An OI of 2,100,003 gives the limit
  1,050,001. An OI of 2^53+3 rounds to 2^53+4, so a cap of 2^52+1 is refused,
  though integer halving would accept it. A negative OI gives a negative limit.
- **`0x4485840(row, asset)`** reads the 96-byte entry `asset % 10000` of the
  table at [row+0x150] (bounds-checked against [row+0x158]) and multiplies its
  word at +0x20 by the asset's value in the OI ring at row +0xf0. The records
  show `None` for an absent value with a negative word (`negative-multiplier`)
  and for an overflowing product (`oi-overflow`). An absent value with a
  non-negative word gives 0.

## Evidence

[`validation.txt`](validation.txt) lists the FDE extents and body SHA-256 of the
24 functions run from their own bytes. It also checks the raw 7 call sites, both
messages and the 0.5 constant. 23 of the functions execute. memchr `0x16818b0`
(GOT `0x64dfcb0`) is never called, because `0x43cd290` scans inline: a byte loop
below 16 bytes and a word loop from `0x43cd370`. The 40 vectors take 26,951
interpreter steps:

| vector | caps (coin/cap, `-` = None) | #115 result |
| --- | --- | --- |
| resolve | abc:X/5000000 abc:Y/- abc:Z/1000000 | 10000, 10001, 10002; then row 1 {10000, 10002} |
| two-dexes | abc:Z/2000000 xyz:A/1050001 | 10002, 20000 on rows 1 and 2 |
| main-coin | BTC/3000000 ETH/- | 0, 1; `0x2c44900` skips Main |
| half-exact, half-below | abc:Y/2000000, /1999999 (OI 4,000,000) | ok, 0xf0 half |
| half-rounded, -below | xyz:A/1050001, /1050000 (OI 3 × 700,001) | ok, 0xf0 half |
| min-cap, too-low | abc:X/1000000, /999999 | ok, 0xf0 too low |
| cap-limit, cap-overflow | abc:X/0x0ccc..cb, /0x0ccc..cc | ok, 0x154 |
| later-entry-fails | abc:X/1000000 abc:Y/1 | 0xf0 too low |
| none-skips-checks | neg:Q/- neg:R/- | ok; OI not read |
| negative-multiplier, oi-overflow | neg:Q, neg:R / 0x0ccc..cb | OI `None`: 0xf0 half |
| negative-oi | neg:S/1000000 (OI −4,000,000) | ok |
| f64-oi, f64-oi-below | big:B/2^52+2, /2^52+1 (OI 2^53+3) | ok, 0xf0 half |
| unknown-dex | qqq:X/- | 0x156 |
| unknown-coin | abc:W/- | 0x68 `abc:W` |
| coin-100, coin-101 | 100- and 101-byte coins | 0x68, 0x158 |
| empty-coin, empty-prefix, two-colons | `''`, `:X`, `abc:X:Y` | 0x68 with the coin |
| error-order | abc:X/1 qqq:Y/- | 0xf0 too low (byte order) |
| sorted-by-asset | big:B, neg:S | result 30002 before 40000 |
| index-word | abc:Y/1000000, row 1 with word 7 | 70001; `0x2c44900` panics (0x156) |
| first-equal-name | dup:A/- with names dup:B, dup:A, dup:A | 10001 |
| no-rows | BTC/- with no rows | unwrap panic on 0x156 |
| long-unknown-dex, -low-cap | `qqq:` + 97 × `X`, cap `-` and 5 | 0x158 |
| long-main | 101 × `Z` (no `:`) | 0x158 |
| entry-before-length | abc:X/1, then `qqq:` + 97 × `X` | 0xf0 too low |
| unknown-dex-low-cap, -cap-overflow | qqq:X/1, /0x0ccc..cc | 0x156 |
| unknown-coin-low-cap, -cap-overflow | abc:W/1, /0x0ccc..cc | 0x68 `abc:W` |
| cap-2^63, cap-2^64-1 | abc:X/2^63, /2^64−1 | 0x154 |

## Negative controls

- **Code bytes:** 10 of 10 single-byte patches change records:
  - coin length bound 100 → 101: 4/40;
  - searched byte `:` → `;`: 27/40;
  - `Some` tag test 1 → 2: 23/40;
  - cap bound `..cc` → `..cb`: 3/40;
  - cap bound `jae` → `jge` at `0x2c4f274` (signed compare): 2/40, the 2^63 and
    2^64−1 caps;
  - minimum cap 1,000,000 → 1,000,001: 6/40;
  - half factor address `0x459490` → `0x459491`: 3/40;
  - `jge` → `jl` at `0x2c4f323`: 15/40;
  - asset base 10000 → 10001 in `0x421a8b0`: 18/40;
  - row name length offset schema+0x10 → +0x18 in `0x446af70`: 29/40.
- **Digest:** `verify.py` refuses an input with another digest.
- **Rust:** `mutate.py` changes one rule at a time in a scratch copy of the
  crate. All 13 mutations fail the replay: integer halving, an inclusive
  minimum, an exclusive bound, a 99-byte coin limit, the last `:`, the slot
  position as the asset base, a missing OI accepted, the last equal name, the
  cap range checked before the DEX lookup or before the asset scan, the length
  checked after the DEX lookup, a signed cap bound, and every length checked
  before the first entry.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-set-oi-caps-resolve/verify.py
sh research/work-items/RE-010-node115-set-oi-caps-resolve/replay.sh
```

## Implementation and comparison

`src/dex-registry/src/registry.rs` adds:
- `DexRegistry::resolve_open_interest_caps(caps, assets, open_interest)`, which
  returns a `BTreeMap<u64, Option<u64>>` keyed by asset;
- `OiCapError`, with the #115 status tag and the owned message of each
  rejection;
- the bounds `OI_CAP_LIMIT` and `OI_CAP_MIN`.

The caller supplies the clearinghouse's `AssetMetadata` and the `0x4485840`
result, because the registry does not model the OI ring or the table.

`src/dex-registry/tests/oi_caps_resolve_emulated.rs` replays all 40 records. For
each one it checks:
- the result map, or the error tag with its message or coin;
- that the current OI is read for exactly the recorded assets, in order, each
  on row `asset / 10000`;
- every HIP-3 `asset_to_oi_cap` after `apply_open_interest_caps`.

## Results and limitations

- **Panic policy.** The crate replaces #115 panics with checked errors:
  `UnknownPdi` (`apply_open_interest_caps`), `IndexOverflow` in admission, and
  the pair-commit packet's out-of-range PDI. The new method follows it.
  - No rows: #115 panics; Rust returns `UnknownDex` (`no-rows`).
  - Overflow in the asset word: #115 panics; Rust returns `AssetIndexOverflow`
    (no vector).
  - A word past the row count: `apply_open_interest_caps` returns `UnknownPdi`
    where #115 panics (`index-word`). It stays as it is.
- **Duplicate names.** `first-equal-name` shows the raw lookup only.
  `AssetMetadata::register` refuses duplicate names.
- **Not exercised:** B-tree action maps, OI maps and results; `0x24a4e60`; the
  bounds panic in `0x4485840`.
- **Next question:** which code writes the OI ring at row +0xf0 and the +0x20
  word of the 96-byte table that `0x4485840` multiplies by? Answering it would
  let the registry compute the half-OI rule without a caller-supplied value.
