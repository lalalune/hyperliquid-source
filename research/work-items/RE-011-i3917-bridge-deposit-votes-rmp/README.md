# RE-011 #3917: Bridge2 `eth_id_to_deposit_votes` vote map, interpreted from #115 serializer 0x44d2370

- Component ID: `bridge` (issue #3917; the 5th and final tracker vote map (`i`) that the Rust
  Bridge2 state encoder writes row by row, completing 15/15 `Bridge2` fields and 5/5 tracker vote
  maps — the explicit next question of `RE-011-i3917-bridge-validator-set-vote-maps-rmp` / PR #12807)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `7fc43b933f`; builds on
  `RE-011-i3917-bridge-state-rmp`, `RE-011-i3917-bridge-withdrawal-signatures-rmp`,
  `RE-011-i3917-bridge-withdrawal-finalized-votes-rmp`, and
  `RE-011-i3917-bridge-validator-set-vote-maps-rmp`; no reference source copied
- Claim status: interpreted behavior (target bytes run by `tools/x86_115.py`); a Rust encoder
  compared byte for byte with every interpreted row (92/92 rows, including 2 `all-five-trackers`
  rows combining all 15 `Bridge2` fields and all 5 tracker vote maps simultaneously)
- Scope included: `0x44d2370` with rows in the vote map of `eth_id_to_deposit_votes` (tracker at
  state +0x18, vote map `i` at state +0x30, `hsc` at state +0x50), plus a combined
  `all-five-trackers` state exercising all 5 tracker vote maps together, reaching 97 FDEs
  (`functions.tsv`): tracker `0x3685970` -> `hsc` `0x420ccf0` and `i` `collect_seq` `0x4155130`
  (key `0x41d2550` -> `0x44d3300` `EthEventId`, `UniqueKeyState` `0x3682ea0`) -> `qst` vote
  `0x44d39a0` (`{user, usd}`) and `vts` `collect_seq` `0x4173a70` (`ValueState` `0x367ba50`) ->
  `vks` `collect_seq` `0x415e1e0` (32-byte validator key `0x41cf830`, unit `0x41d0200`) and live
  `hvs` `collect_seq` `0x414fbb0` (20-byte deposit member address `0x41cf6c0`, unit `0x41d0200`);
  deques, wrapped deques, and B-trees of height 0 and 1 at all four map levels (`outer`, `vts`,
  `vks`, `hvs`).
- Scope excluded: B-trees of height 2 or more; the buffered (`len > u32::MAX`) path of `collect_seq`;
  whether #115 stores deposit keys/votes in the exact same `Ord` order as the crate (`0x44d2370`
  iterates rows in stored order); serializer bytes mode (`0` in every row). No byte-window or gate
  claim.

## Reproduce

```sh
python3 -Bu research/work-items/RE-011-i3917-bridge-deposit-votes-rmp/verify.py --check
python3 -Bu research/work-items/RE-011-i3917-bridge-deposit-votes-rmp/verify.py --rust-mutants
cargo test --manifest-path src/bridge/Cargo.toml --offline --locked --test state_rmp_emulated
(cd research/work-items/RE-011-i3917-bridge-deposit-votes-rmp && shasum -a 256 -c MANIFEST.sha256)
```

Static only; the captured binary is read as data and never executed. `verify.py` refuses Python
`-O` (`if not __debug__: raise SystemExit(...)`), reuses the allocator/libc machine and L1Map
placement of `RE-011-i3917-bridge-withdrawal-signatures-rmp` (`run_with`, `put_map`), and verifies
every run frees every heap block it allocates. `offline.log` holds the verbatim stdout of
`verify.py --check`; `rust-mutants.log` holds the verbatim stdout of `verify.py --rust-mutants`.

## Evidence

Joins verified from `#115` ELF bytes by `verify.py`:

- 16 direct call targets from `0x44d240e -> 0x3685970` down to `0x415e488 -> 0x41cf830`,
  `0x415e49a -> 0x41d0200`, `0x414fe68 -> 0x41cf6c0`, and `0x414fe7a -> 0x41d0200`.
- 17 exact `.eh_frame` half-open FDE ranges `[start, end)`:
  `[0x367ba50, 0x367bcea)`, `[0x3682ea0, 0x3683166)`, `[0x3685970, 0x3685bf5)`,
  `[0x36879a0, 0x368851f)`, `[0x368d380, 0x368e2dd)`, `[0x414fbb0, 0x414fff5)`,
  `[0x4155130, 0x4155978)`, `[0x415e1e0, 0x415e615)`, `[0x4173a70, 0x4173eb9)`,
  `[0x41cf6c0, 0x41cf825)`, `[0x41cf830, 0x41cf9a1)`, `[0x41d0200, 0x41d03c4)`,
  `[0x41d2550, 0x41d2666)`, `[0x420ccf0, 0x420ce28)`, `[0x44d2370, 0x44d279a)`,
  `[0x44d3300, 0x44d3575)`, and `[0x44d39a0, 0x44d3ad2)`.
- 30 instruction operands pinning every row stride, field offset, hex buffer length, and the quorum
  `qst` tag `0` + 32-byte payload stores in both deposit decision functions (`0x368dded`/`0x368de06`/
  `0x368de0b` in `0x368d380` and `0x3688223`/`0x3688234`/`0x3688239` in `0x36879a0`), plus 9 string
  literals (`eth_id_to_deposit_votes`, `user`, `usd`, `qst`, `vts`, `Q`, `N`, `vks`, `hvs`).

Observations (from the interpreted `#115` runs unless marked as read from code):

1. `eth_id_to_deposit_votes.i` (`state +0x30`, `0x4155130`) is an array of `[EthEventId, UniqueKeyState]`
   pairs; flat rows are `0x88` bytes with `EthEventId` (`0x40` bytes, written by `0x41d2550 -> 0x44d3300`
   as `{b, t, e, i, h}`) at `+0` and `UniqueKeyState` (`0x48` bytes, written by `0x3682ea0`) at `+0x40`.
2. `UniqueKeyState` (`0x48` bytes): `qst` tag word at `+0` (`1` writes `"N"`, `0` writes
   `{"Q": DepositVotePayload}` from `+8` via `0x44d39a0`) and `vts` L1Map at `+0x28` (`0x4173a70`),
   written `{qst, vts}`. Read from code: both `0x368d380` (`vote_eth_deposit`) and `0x36879a0`
   (`decide_open`) store `qst` tag `0` at `+0` and the 32-byte decided payload at `+8..+0x28`.
3. `DepositVotePayload` (`0x44d39a0`, `0x20` bytes): `usd: u64` at `+0`, `user: [u8; 20]` at `+8`,
   4 bytes padding; written `{user, usd}` (`0x82`/`0x92`) with `user` formatted as `"0x"` + 40
   lowercase hex digits.
4. `vts` rows (`0x4173a70`, `0x60` bytes): `DepositVotePayload` at `+0` and `ValueState` (`0x40`
   bytes, written by `0x367ba50` as `{vks, hvs}`) at `+0x20`.
5. `vks` (`0x415e1e0`, `0x20`-byte rows) writes an array of `[validator_key_0x64hex, nil]` pairs
   (`0x41cf830`, `0x41d0200`).
6. Unlike the other four Bridge2 trackers whose `hvs` holds the uninhabited `NoVoter`, deposit
   `hvs` (`0x414fbb0`, `0x14`-byte rows) is live: each 20-byte deposit member `Address` is written
   as a 2-element pair `[member_0x40hex, nil]` (`0x41cf6c0`, `0x41d0200`).
7. B-tree leaf/internal node layouts uniquely identified by height-0 and height-1 permutation tests
   against flat deque output (`controls.tsv`, 19 node-order rows across all 4 levels):
   - outer (`EthEventId` -> `UniqueKeyState`): `keys +0`, `parent +0x2c0`, `values +0x2c8`,
     `parent_idx +0x5e0`, `len +0x5e2`, `edges +0x5e8`
   - `vts` (`DepositVotePayload` -> `ValueState`): `values +0`, `keys +0x2c0`, `parent +0x420`,
     `parent_idx +0x428`, `len +0x42a`, `edges +0x430`
   - `vks` (`ValidatorKey` -> `()`): `keys +0`, `parent +0x160`, `parent_idx +0x168`, `len +0x16a`,
     `edges +0x170`
   - `hvs` (`Address` -> `()`): `parent +0`, `keys +0x8`, `parent_idx +0xe4`, `len +0xe6`,
     `edges +0xe8`

Table (`oracle.tsv`, 92 rows, 46 per mode): empty deque/tree, key-only, decided without votes, all
6 `EthEventId` event tags (`0..=5`), all 11 MessagePack integer widths, all-zero/all-`0xff`
addresses/hashes, `vks`-only, `hvs`-only, both `vks`+`hvs`, quorum matching, quorum on another vote,
empty voters, two votes, `vts` height-0 and height-1 (13-vote) B-trees, wrapped `vts`, `vks` 64-flat
/ 70-tree / wrapped, `hvs` 64-flat / 70-tree / wrapped, outer 3 / 12 (flat & tree) / 23-tree /
wrapped, `full` (`state-rmp` full + deposit votes), and `all-five-trackers` (`state-rmp` full + all
5 tracker vote maps populated simultaneously).

Target byte-patch controls (`controls.tsv`, 10 ELF patches over the 88 non-empty rows + 19 B-tree
node-order rows = 29 rows total): every single ELF patch changes or stops 28–88 rows, and only the
unique layout at each of the 4 B-tree levels matches the deque output at both height 0 and height 1.

## Implementation and comparison

- `src/bridge/src/state_rmp.rs`:
  - Added `DepositVoteValueState { vks, hvs }`, `DepositVoteState { qst, vts }`,
    `impl VoteMapKey for EthEventId`, `impl VoteRmp for DepositVotePayload`,
    `encode_deposit_vote_map`, and `deposit_vote_rows`.
  - Removed the `if !votes.entries.is_empty() { return None; }` refusal in
    `encode_bridge2_msgpack`; all 15/15 `Bridge2` fields and all 5/5 tracker vote maps now encode
    row by row.
- `src/bridge/tests/state_rmp_emulated.rs`:
  - `deposit_vote_rows_match_interpreted_115_bytes`: verifies all 92/92 interpreted rows both via
    spliced `encode_deposit_vote_map` AND through full `Bridge2State` (`deposit_vote_rows` +
    `encode_bridge2_msgpack`), including both `all-five-trackers` rows.
  - `deposit_vote_map_controls_are_told_apart`: verifies mode flip, event key, `qst`, vote `user`,
    vote `usd`, `vks`, `hvs`, and cleared `hvs` all alter the encoded bytes.
  - `live_deposit_votes_with_validators_and_members_encode_end_to_end`: drives `Bridge2State::vote_eth_deposit`
    with both validators and deposit members across pending and decided states.
  - Updated `a_state_with_invalid_rows_is_refused_and_all_five_trackers_encode` to confirm valid
    deposit vote entries encode while invalid `event_tag >= 6` entries are refused.
- Rust mutation controls (`verify.py --rust-mutants`, `rust-mutants.log`): 8/8 mutations of
  `src/bridge/src/state_rmp.rs` (`user`->`destination`, `qst` forced `N`, `hvs` forced empty,
  `hvs` without `[addr, nil]` pair, `vks` reversed, `hvs` reversed, map forced empty, `usd`/`user`
  swapped) each exit `101` with `test result: FAILED.`.

## Results and limitations

- 92/92 interpreted `#115` rows match Rust byte for byte (92/92 also end-to-end through
  `Bridge2State` + `encode_bridge2_msgpack`, including 2/2 `all-five-trackers` rows).
- 10/10 ELF byte-patch controls, 19/19 B-tree node-order controls across all 4 levels, `-O`
  assertion guard, and 8/8 Rust mutation controls all pass.
- Not covered: B-trees of height 2 or more, buffered `len > u32::MAX` sequences, serializer bytes
  mode, and independent proof of `#115` `Ord` insertion order on `EthEventId` / `DepositVotePayload`.
- No gate change requested.
