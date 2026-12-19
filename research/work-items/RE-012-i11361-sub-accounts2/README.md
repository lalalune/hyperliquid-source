# RE-012 #11361 · subAccounts2 lists a clearinghouseState for each DEX a sub-account uses

- Component ID: info-api / hl-node HTTP server
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `e25ee6a27d` (origin/main)
- Claim status: observation (anchors, interpreted replies), inference (the meaning of user
  record words +0x20 and +0x48, taken from the packets named below), assumption (exchange
  +0x7b9 is clear in hl-node, which has no state for it)
- Scope included: request 19 `subAccounts2`, from the reader `0x2a35de0` through the row
  constructor `0x2cfa800` to the reply bytes of selector arm 20. Excluded: the request arm
  and future (w20 table row 19), the bodies of `0x2b91f90`, `0x296a390`, `0x2a8a600` and the
  insert `0x24bbed0`, the B-tree form of the DEX pairs (taken at 64 entries), and the
  meaning of exchange bytes +0x7b8/+0x7b9.

The ELF was read as data. Only the shared interpreter `tools/x86_115.py` ran its
instructions, and only reconstructed code ran on synthetic state over loopback.

## Evidence

All addresses are static virtual addresses. [`observations.txt`](observations.txt) has every
anchor with its bytes, the FDE extents, the arm table entries and the controls.

1. The reader `0x2a35de0` (the timed closure of request 19 in
   [w20](../RE-001-i11361-w20-info-request-evidence/table.md)) looks up the owner in the rows
   at exchange +0x47c8 (`0x2a35f17`, `0x4716880`) without selecting a DEX first. A miss is
   None (`0x2a360cb`); both cases return tag 0x1a2. The collector `0x236be20` builds
   0x110-byte rows with `0x2cfa800`.
2. The constructor `0x2cfa800` visits the DEX rows (exchange +0x1338, count +0x1340, stride
   0x510) in order. For each it looks the sub-account up in DEX +0x60 (`0x4716be0`, default
   record `0x64fda80` on a miss) and skips the DEX when both record +0x48 and +0x20 are zero
   (`0x2cfa8e6`..`0x2cfa8f2`). Inference: +0x48 is the cross balance
   ([liquidation backstop](../../../src/clearinghouse/src/liquidation.rs), RE-010-node115-account-preparation)
   and +0x20 the nonzero-position count (RE-007-node115-update-leverage-margin-gate,
   RE-010-node115-account-preparation). The key is the DEX name, empty when DEX +0x378 is
   i64::MIN (the first DEX). The value is `0x2b91f90` with that record as R8, the call that
   the clearinghouseState reader makes after its own lookup (`0x2b91fb5`). Pairs are kept
   sorted: `0x24c8280` binary-searches with a bytewise compare, then length.
3. The spot state is `0x296a390` with ECX = 0 (`0x2cfb1ed`); `subAccounts` passes 1. Mode 0
   takes the portfolio-margin path for account class 3 and up
   ([RE-012-i11361-sub-accounts](../RE-012-i11361-sub-accounts/README.md), item 3).
4. The abstraction byte at +0x108 comes from the account class (byte +0x3c of `0x2a8a600`)
   and exchange +0x7b8/+0x7b9 (`0x2cfb21c`..`0x2cfb2d3`): class 4 gives 3, or 1 when +0x7b8
   is 1; another class gives 1 when +0x7b9 is set, else the class byte of 0x04020100
   (0, 1, 2, 3 -> 0, 1, 2, 4). The jump table 0x641f40 of `0x2ede720` names the values
   `default`, `disabled`, `dexAbstraction`, `portfolioMargin`, `unifiedAccount`.
5. The row writer `0x2f13750` writes `name` (+0xa8), `subAccountUser` (+0xe0), `master`
   (+0xf4), `dexToClearinghouseState` (+0xc0, `0x2ec1920` -> `0x2eaefc0`, 136-byte pairs,
   value at +0x18 through `0x2f13fb0`), `spotState` through `0x2f16000` as `subAccounts`
   does, then `abstraction` through `0x2f15ec0` only when the byte is not 0 (`0x2f13851`).

## Interpreted replies

`replay.py` runs the reply selector `0x2f00c30` with the machine and allocator of
[RE-015-i3921-info-reply-bytes-115](../RE-015-i3921-info-reply-bytes-115/README.md): every
function below the selector runs from #115 bytes, only jemalloc and libc `mem*` are served,
and every payload block must be freed with its exact size. That ties the row layout to the
drop code (`0x2f025a0`, `0x2ee8360`): 0x110-byte rows, the ring `{cap, ptr, head, len}` of
0x88-byte pairs with a String key, the 168-byte spot value and the abstraction byte.

Six arm-20 replies are in [`vectors.tsv`](vectors.tsv): `null`, `[]`, a row without DEX
pairs, one with the first DEX, rows with two and three named DEXes (one ring wrapped with
head 2), every abstraction value 0 to 4, a name and a DEX name with every escape class.
For each row, arm 8 runs on each nested clearinghouse value and arm 9 on the spot value (15
nested replies); [`rows.tsv`](rows.tsv) has them. `replay.py` requires each arm-20 reply to
equal `[{"name":…,"subAccountUser":"0x…","master":"0x…","dexToClearinghouseState":[[dex,<arm 8>],…],"spotState":<arm 9>[,"abstraction":name]}]`
byte for byte. Seven single-byte patches (row brace, master offset, key length and offset
of the pairs, abstraction offset and key length, value offset within a pair) each change a
reply.

## Implementation and comparison

- `sub_accounts::info2_row_json` writes one row. `the_sub_accounts2_row_writer_matches_node_115`
  rebuilds all six arm-20 replies (8 DEX pairs) from `rows.tsv` and compares them byte for byte.
- `sub_accounts::abstraction` is the byte of item 4; a unit test checks classes 0 to 4 and
  the flag cases.
- `sub_accounts::info2_reply` serves the request: an owner without rows is `null` and no DEX
  is refused. Only the first DEX exists in hl-node; it is listed when the sub-account's cross
  balance or a position size is nonzero, with the hl-node `clearinghouse_state::json` reply.
  The spot value is `spot_state::json`: no account here has a class, so mode 0 and mode 1
  give the same reply. With class 0 and +0x7b9 taken as clear the abstraction is 0 and
  omitted. hl-node answers `subAccounts2` from it; it was HTTP 500 before.
- `sub_accounts2_lists_the_dexes_that_each_sub_account_uses` creates two sub-accounts in
  stored blocks, funds the first with 3 USD and the second with 1.25 USDC spot, checks that
  only the first lists `""`, that `null` is returned for a sub-account and a user without
  rows, and that the pair goes away after the 3 USD is moved back.
  `sub_accounts2_has_no_dex_to_refuse` checks `null` over loopback HTTP.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
p=research/work-items/RE-012-i11361-sub-accounts2
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
git diff --exit-code -- "$p/vectors.tsv" "$p/rows.tsv"
CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib sub_accounts
CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --test block_actions
bash "$p/controls.sh"   # four source faults, each must fail a test; restores the file
```

[`offline.log`](offline.log) has the selected output.

## Results and limitations

- Covered: the reader without DEX selection, the null and empty replies, the DEX filter and
  key, the spot mode, the abstraction byte and the row layout on six interpreted replies.
  `subAccounts2` is now answered from synchronized local state.
- The nested values equal the standalone replies by the same argument as `subAccounts`:
  the same callees with the same arguments. Their own limits (no outcome tokens, EVM
  escrows or portfolio margin in hl-node) are those of RE-012-i3929-clearinghouse-state-reply
  and RE-012-i3929-spot-state-reply.
- The words +0x20/+0x48 are named from other packets, not traced again here. hl-node keeps
  zero-size positions only with an isolated balance; those are not counted, as +0x20 counts
  nonzero positions.
- Named DEXes, account classes and the exchange bytes +0x7b8/+0x7b9 have no state in
  hl-node, so the abstraction values other than 0 and the sorted order of several DEX keys
  are covered only by the interpreted writer, not by an hl-node state test.
- No progress gate is requested. Next: `userRateLimit` from the rate budget `0x2b91990`.
