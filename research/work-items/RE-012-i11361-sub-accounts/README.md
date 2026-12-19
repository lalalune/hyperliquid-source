# RE-012 #11361 · subAccounts nests the clearinghouseState and spot replies

- Component ID: info-api / hl-node HTTP server
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `9ec5f3d02e` (origin/main)
- Claim status: observation (anchors, interpreted replies), inference (the meaning of the
  spot mode byte of the spotClearinghouseState closure, noted below)
- Scope included: request 18 `subAccounts` from the reader `0x297acc0` to the reply bytes
  of selector arm 19. Excluded: the request arm and future (w20 table row 18), the
  context selector `0x446af70` itself, the body of `0x2b91f90` and `0x296a390` beyond the
  branch cited, and `subAccounts2` (arm 20).

The ELF was read as data. Only the shared interpreter `tools/x86_115.py` ran its
instructions, and only reconstructed code ran on synthetic state over loopback.

## Evidence

All addresses are static virtual addresses. [`observations.txt`](observations.txt) has every
anchor with its bytes, the FDE extents, the arm table entries and the controls.

1. The reader `0x297acc0` refuses a DEX name over 100 bytes with tag 0x158 (`0x297acfb`),
   then selects the DEX through GOT `0x64e6a68` -> `0x446af70` on state +0x1330
   (`0x297ad3a`). A tag other than 0x1a2 is the reply error (`0x297ad44`). Only then does it
   look up the owner in the rows at state +0x47c8 (`0x297ad50`, `0x4716880`). So an unknown
   DEX is an error also for an owner without rows. A miss is None. The rows are 64 bytes
   (`shl rax, 6`) and the collector `0x234e4a0` keeps their order.
2. The row constructor `0x2cfa630` calls `0x2b91f90` with the sub-account, the selected DEX,
   the scope `{u32 0, state}` and R8 = 0 (`0x2cfa698` to `0x2cfa6c8`). The clearinghouseState
   reader `0x297bb50` makes the same call after the same selector (`0x297bbb0` to
   `0x297bbf5`). The constructor then calls `0x296a390` with ECX = 1 (`0x2cfa6ea`).
3. `0x296a390` keeps ECX in EBP (`0x296a3a1`). With it set, it skips the portfolio-margin
   path `0x2c64870` (`0x296a532`/`0x296a535`); without it, accounts of class 3 and up take
   that path. The spotClearinghouseState closure passes a byte of its capture as ECX
   (`0x2a3af89`, `0x2a3b0bc`). Inference: that byte is `ignorePortfolioMargin`, so a
   sub-account row has the spot reply that ignores portfolio margin.
4. The row writer `0x2f135d0` writes `name` (+0xa8), `subAccountUser` (+0x130), `master`
   (+0x144), then `clearinghouseState` through `0x2ec96e0`, which tail-jumps to `0x2f13fb0`
   (`0x2ec979a`), and `spotState` through `0x2f16000` -> `0x2ebd2c0`, which tail-jumps to
   `0x2f0eb30` (`0x2ebd37a`). Arm 8 (`0x2efa180`) calls the same `0x2f13fb0` (`0x2efa1d1`)
   and arm 9 (`0x2efe550`) the same `0x2f0eb30` (`0x2efe5a1`).

## Interpreted replies

`replay.py` runs the reply selector `0x2f00c30` with the machine and allocator of
[RE-015-i3921-info-reply-bytes-115](../RE-015-i3921-info-reply-bytes-115/README.md): every
function below the selector runs from #115 bytes, only jemalloc and libc `mem*` are served,
and every payload block must be freed with its exact size. This ties the payload layouts to
the node's drop code: Option<Vec> of 344-byte rows (None is the capacity 2^63), a 168-byte
spot value (arm 9 copies 0xa8 bytes), a 112-byte clearinghouse value and 128-byte balance
rows.

Six arm-19 replies (`null`, `[]`, one to three rows, a name with every escape class,
addresses 0x00 to 0xff, amounts from -0 to 2^70, portfolio fields present and absent) are in
[`vectors.tsv`](vectors.tsv). For each of the seven rows, arms 8 and 9 run on the same nested
values; [`rows.tsv`](rows.tsv) has their bodies. `replay.py` requires each arm-19 reply to
equal `[{"name":…,"subAccountUser":"0x…","master":"0x…","clearinghouseState":<arm 8>,"spotState":<arm 9>}]`
byte for byte. Seven single-byte patches of the row writer (brace, three key lengths, the
master and clearinghouse offsets, the spotState key length) each change a reply.

Finding: the info-api writer `sub_accounts_json` (`src/info-api/src/response/extended.rs`)
writes a reduced clearinghouseState without `totalMarginUsed`, `crossMarginSummary` and
`crossMaintenanceMarginUsed`, and a spot object without the portfolio fields. It does not
match these replies. hl-node does not use it; the info-api crate belongs to #3921 and is
left unchanged here.

## Implementation and comparison

- `sub_accounts::info_row_json` writes one row from the two nested replies.
  `the_sub_accounts_row_writer_matches_node_115` rebuilds all six arm-19 replies from
  `rows.tsv` with it and compares them byte for byte.
- `sub_accounts::info_reply` serves the request: an unknown DEX is an error before the rows
  are read, an owner without rows is `null`, and each row nests the hl-node
  `clearinghouse_state::json` and `spot_state::json` replies of the sub-account, with the
  owner as `master`. hl-node answers `subAccounts` from it; it was HTTP 500 before.
- `sub_accounts_info_nests_the_replies_of_each_sub_account` creates two sub-accounts in
  stored blocks, moves 3 USD and 1.25 USDC to the first, and checks the reply, the order of
  creation, the balances, `null` for a sub-account and a user without rows, and the DEX
  error. `sub_accounts_select_the_dex_before_the_rows` checks `null` and the 500 over
  loopback HTTP.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
p=research/work-items/RE-012-i11361-sub-accounts
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
git diff --exit-code -- "$p/vectors.tsv" "$p/rows.tsv"
CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib sub_accounts
CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --test block_actions
bash "$p/controls.sh"   # three source faults, each must fail a test; restores the file
```

[`offline.log`](offline.log) has the selected output.

## Results and limitations

- Covered: the order of DEX selection and row lookup, the null and empty replies, and the
  row layout with the nested replies on six interpreted replies. `subAccounts` is now
  answered from synchronized local state.
- The nested values are equal to the standalone replies because both use the same callee
  with the same arguments; the replies of `0x2b91f90` and `0x296a390` themselves are those
  of RE-012-i3929-clearinghouse-state-reply and RE-012-i3929-spot-state-reply, with their
  limits (no outcome tokens, EVM escrows or portfolio margin in hl-node).
- Positions were left empty in the interpreted clearinghouse values; their writer
  `0x2f06b30` is covered by the clearinghouse packets.
- The error text and status of a refused DEX are local (500), as for `clearinghouseState`.
- No progress gate is requested. Next: `subAccounts2` (arm 20, `0x2f13750`), then
  `userRateLimit` from the rate budget `0x2b91990`.
