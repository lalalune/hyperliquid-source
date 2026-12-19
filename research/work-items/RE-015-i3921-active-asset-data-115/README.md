# RE-015 #3921: info-api activeAssetData reply against node #115 (arm 13, writer 0x2f13e00)

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `5894a10617`. No reference source for the node code.
- Claim status: observation for the reply bytes (interpreted from #115 by `replay.py`) and the
  payload layout read by the writer; observation for the info-api comparison.
- Scope included: arm 13 of the reply selector `0x2f00c30` (`0x2f011d5`, constructor
  `0x2eff4f0`, writer `0x2f13e00` and its field writers), compared with
  `ActiveAssetDataSnapshot::to_json` and the handler's `activeAssetData` answer.
- Scope excluded: the query that builds the payload (max trade sizes, available to trade, mark
  price and leverage of a user and coin), the node's answer for a user or coin without data,
  byte identity, and every progress gate. No byte window is registered.

## Why

Arm 13 was not among the 25 arms interpreted by `RE-015-i3921-info-reply-bytes-115`, and the
info-api writer was only checked against hand-written fixtures.

## Reproduce

From the repository root, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0:

```sh
p=research/work-items/RE-015-i3921-active-asset-data-115
python3 "$p/verify.py"      # re-runs replay.py from #115, then the info-api test
bash "$p/controls.sh"       # five source faults, each must fail the test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`replay.py` executes the selector and everything below it from the pinned ELF through
`tools/x86_115.py` with the machine of `RE-015-i3921-info-reply-bytes-115`. The ELF is read as
data and is never executed. Only jemalloc `malloc`/`realloc`/`sdallocx` and libc `mem*` are
served. The coin String must be freed with its exact size by the reply's own drop.

Its stdout is `observations.txt`. It writes `replies.tsv`: 6 replies, with every f64 recorded
as its bit pattern.

## Evidence

All addresses are static VAs. FDE extents and instruction bytes are in `observations.txt`.

- Table `0x642598` entry 13 is `0x2f011d5`. It copies the 0x68 bytes at reply +8 and calls
  `0x2eff4f0`. That function calls the writer `0x2f13e00` at `0x2eff541`.
- Payload read by `0x2f13e00`, in key order:

  | key | offset | writer |
  | --- | --- | --- |
  | `user` | [u8; 20] +0x50 | `0x2ec45d0` |
  | `coin` | String +0x00 | `0x2ec25a0` |
  | `leverage` | +0x18: tag byte (0 cross), u32 +0x1c, f64 rawUsd +0x20 | `0x2ec2ac0` -> `0x2f061b0` |
  | `maxTradeSzs` | (f64, f64) +0x28 | `0x2ebdee0` |
  | `availableToTrade` | (f64, f64) +0x38 | `0x2ebdee0` |
  | `markPx` | f64 +0x48 | `0x2ebfd30` |

  The key literals are at `0x459fa4`, `0x459ec0`, `0x458f18`, `0x644263`, `0x452e70` and
  `0x64426e`.
- The leverage sub-object is the same `0x2f061b0` the position rows use
  (`RE-015-i3921-asset-positions-115`).
- Corruption controls in `replay.py`: 7 one-byte patches. Five change a field displacement
  and two change a key length. Each one changes at least one of the 6 replies.

Vectors cover:

- a payload of cross 1 and zeros;
- cross and isolated leverage;
- an escaped coin (`"`, `\`, `\b`, `\f`, controls, DEL, non-ASCII) and an empty coin;
- leverage values 0 and 2^32-1, and rawUsd 2^70;
- the amounts 1e21, -0.0, -4e-11, ±6e-11/5e-11, 2^-11, 999.99999999999 and 1.23456789016;
- ±inf and NaN;
- addresses 0x00.., 0xff.. and 0x80..0x93.

## Implementation and comparison

No info-api source change was needed. `src/info-api/tests/active_asset_data_115.rs` rebuilds
each payload as an `ActiveAssetDataSnapshot`. The amounts and rawUsd are the `wire_amount`
text of the same f64 bit patterns. The test requires:

- `to_json(user, coin)` to equal the node reply for all 6 cases;
- the same bytes from `InfoApiServer::handle_post` for `activeAssetData`, with the snapshot
  stored under (user, coin) and the coin sent as the node escaped it. The handler's string
  decoding round-trips every escape class;
- `ActiveAssetDataSnapshot::default()` to be the "default" payload, and the handler's answer
  for an empty state to equal the node's reply to that payload.

Controls (`controls.sh`; each fault restores the file afterwards): markPx unquoted, the
maxTradeSzs pair order, a misspelt availableToTrade key, the cross value quoted, and the
handler looking up the coin in another spelling. All 5 are rejected.

## Results and limitations

- All 6 #115 arm-13 replies equal the info-api writer and handler byte for byte. This includes
  the f64 text of every amount (`wire_amount` against `0x2ebfd30`/`0x2ebdee0`) and the coin
  escaping.
- The "default" case shows only that the writer gives the handler's default text for a payload
  of cross 1 and zeros. It does not establish that the node builds that payload for a user or
  coin without data. The handler's fallback stays an unverified assumption.
- The values the query computes are inputs here and are not checked.
- No gate change is requested.
