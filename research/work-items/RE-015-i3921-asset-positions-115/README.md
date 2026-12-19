# RE-015 #3921: assetPositions of the info-api clearinghouseState reply against node #115

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `70cd316bd3`. No reference source for the node code.
- Claim status: observation for the reply bytes (interpreted from #115 by `replay.py`) and the
  row layout read by the writers; observation for the info-api comparison. The flat-row
  filter is another packet's claim (see Results).
- Scope included: the `assetPositions` array of the arm-8 (`clearinghouseState`) reply of
  selector `0x2f00c30`: sequence writer `0x2ec8ab0`, row writer `0x2ee20a0`, position writer
  `0x2f06b30` and its field writers (`0x2ec4170` Option<f64>, `0x2f061b0` leverage, `0x2f071e0`
  maxLeverage, `0x2f070e0` -> `0x2f182e0` cumFunding, `0x2ebfd30` f64 text); compared with
  info-api `clearinghouse_state_json` / `asset_positions_json` and the handler's
  `clearinghouseState` answer.
- Scope excluded: the state query that produces the rows (`0x2b91f90` and the position
  producers), the DEX selection of `0x297bb50`, byte identity of any function, and every
  progress gate. No byte window is registered.

## Why

`RE-015-i3921-sub-account-replies-115` (round 5) matched 15 arm-8 values, all with an empty
`assetPositions`; positions inside the reply were listed as not exercised.

## Reproduce

From the repository root, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0:

```sh
p=research/work-items/RE-015-i3921-asset-positions-115
python3 "$p/verify.py"      # re-runs replay.py from #115, then the info-api test
bash "$p/controls.sh"       # eight source faults, each must fail the test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`replay.py` executes the reply selector `0x2f00c30` and everything below it from the pinned
ELF through `tools/x86_115.py` with the machine of `RE-015-i3921-info-reply-bytes-115` (the
ELF is read as data, never executed; only jemalloc `malloc`/`realloc`/`sdallocx` and libc
`mem*` are served). Every payload block, including each row's coin string and the row
buffer, must be freed with its exact size by the reply's own drop, so the row stride and the
String position are also checked by the destructor. Its stdout is `observations.txt`; it
writes `replies.tsv` (9 replies) and `positions.tsv` (16 rows, every f64 as its bit pattern).
`verify.py` requires both to equal the SHA-256 in `MANIFEST.sha256` and runs
`src/info-api/tests/asset_positions_115.rs`. Output is in `offline.log`.

## Evidence

All addresses are static VAs; FDE extents are in `observations.txt`.

- `0x2ec8ab0` (FDE `..0x2ec8d3e`) writes `[`, calls `0x2ee20a0` for the first row, then
  `len*16*9` (`0x2ec8b9a`, `0x2ec8b9e`) bytes in steps of `0x90` (`0x2ec8ba2`) with `,`
  between rows. It has no test on the row's contents: every row it is given is written.
- `0x2ee20a0` writes `{"type":"oneWay","position":` (keys `0x45a144`, `0x459870`) and passes
  the row itself (`mov rcx, rbx` at `0x2ee2111`) to `0x2ec9e60` -> `0x2f06b30`.
- 144-byte position row read by `0x2f06b30`, in key order:

  | key | offset | writer |
  | --- | --- | --- |
  | `coin` | String +0x20 (cap, ptr, len) | `0x2ec25a0` |
  | `szi` | f64 +0x48 | `0x2ebfd30` |
  | `leverage` | +0x38: tag byte (0 cross), u32 value +0x3c, f64 rawUsd +0x40 | `0x2ec2ac0` -> `0x2f061b0` |
  | `entryPx` | Option<f64>: tag byte +0x00, value +0x08 | `0x2ec4170` (null when the tag is 0) |
  | `positionValue`, `unrealizedPnl`, `returnOnEquity` | f64 +0x50, +0x58, +0x60 | `0x2ebfd30` |
  | `liquidationPx` | Option<f64> +0x10 / +0x18 | `0x2ec4170` |
  | `marginUsed` | f64 +0x68 | `0x2ebfd30` |
  | `maxLeverage` | u8 +0x88 | `0x2f071e0` -> `0x2ec0710` |
  | `cumFunding` | `{allTime, sinceOpen, sinceChange}` f64 +0x70, +0x78, +0x80 | `0x2f070e0` -> `0x2f182e0` |

  This agrees with the offsets in `RE-012-position-integer-115/position-json`, which reached
  `0x2f06b30` from the snapshot path; here they are confirmed by interpreting arm 8.
- Corruption controls in `replay.py`: 13 one-byte patches of the path (row stride, each field
  displacement, the leverage value offset and the Option tag compare) each change at least
  one of the 9 replies or fault the run.

Vectors (`replies.tsv`): an empty list; one cross row; one isolated row; cross + isolated;
an escaped coin (`"`, `\`, `\b`, `\f`, controls, DEL, non-ASCII) with `szi` 1e21, leverage
value 2^32-1, rawUsd 2^70, both prices null and maxLeverage 255; an empty coin with leverage 0
and maxLeverage 0; a row with ±inf and NaN in eight fields; four rows; and a flat row
(`szi` 0.0) between two others, plus the same reply without it. Amounts include -0.0,
-4e-11, -6e-11, 5e-11, 2^-11, 999.99999999999 and 1.23456789016. `time` covers 0, 1 and
2^64-1.

## Implementation and comparison

No info-api source change was needed. `asset_positions_115.rs` rebuilds each case as a
`ClearinghouseStateReply` from the same f64 bit patterns (margin summaries, the two margin
amounts and leverage `rawUsd` as `wire_amount` text, positions as `AssetPositionSnapshot`),
and requires:

- `clearinghouse_state_json` to equal the node reply for the 8 cases without a flat row
  (13 rows), and the same bytes from `InfoApiServer::handle_post` for `clearinghouseState`
  with the summary and rows stored for one user;
- for the flat case, the info-api answer to equal the node reply without the flat row and to
  differ from the node reply with it;
- both leverage kinds, both null prices, maxLeverage 255 and a NaN to occur, and the 9 node
  replies to be distinct.

Controls (`controls.sh`, each fault restores the file): maxLeverage quoted, sinceOpen and
sinceChange swapped, entryPx always null, liquidationPx taken from entryPx, isolated tag
renamed, flat rows written, `-0.0` kept by `wire_amount`, handler dropping stored rows. 8/8
rejected.

## Results and limitations

- 8/8 #115 arm-8 replies with positions (13 rows) equal the info-api writer and handler byte
  for byte, including the f64 text of every position amount (`wire_amount` against
  `0x2ebfd30`) and coin escaping.
- The node writer `0x2ec8ab0` writes a `szi` 0.0 row; info-api's `asset_positions_json` drops
  it. The info-api comment attributes the drop to the producer (`0x2c7fd9d`, FDE
  `0x2c7fd80..0x2c80666`; see `RE-015-node115-info-api-position-filter-closure`). This packet
  does not re-derive that producer, so whether a flat row can reach the writer is not
  established here; the difference is recorded, not changed.
- Leverage `rawUsd` is a `String` in info-api; it is compared as `wire_amount` of the node's
  f64. The values the state queries compute (margin, ROE, liquidation price) are inputs here,
  not checked.
- No gate change requested. Next: the DEX refusal of `0x297bb50` / `0x297acc0` for
  `clearinghouseState` and `subAccounts`, which info-api does not reproduce.
