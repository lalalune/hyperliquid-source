# RE-011 #3917: Bridge2 `withdrawal_finalized_votes` vote map, interpreted from #115 serializer 0x44d2370

- Component ID: `bridge` (issue #3917; second tracker vote map (`i`) that the Rust Bridge2 state
  encoder writes row by row)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: on top of `RE-011-i3917-bridge-withdrawal-signatures-rmp`
  (same branch); no reference source copied
- Claim status: interpreted behavior (target bytes run by `tools/x86_115.py`); a Rust encoder
  compared byte for byte with every interpreted row; the join to the crate's state is an inference
  (below)
- Scope included: `0x44d2370` with rows in the vote map of `withdrawal_finalized_votes` (state
  +0xb8, map at +0xd0), and the 75 FDEs reached (`functions.tsv`): field writer `0x44f7b50` ->
  tracker `0x3683bd0` -> `collect_seq` `0x41625c0` (key `0x41d30c0`, `UniqueKeyState` `0x367e750`)
  -> `vts` `0x414b670` (H256 vote inline, ValueState `0x41d1590` -> `0x367b220`) -> `vks`
  `0x415e1e0` (key `0x41cf830`, unit value `0x41d0200`) and `hvs` `0x412c4c0`; deques, wrapped
  deques and B-trees of height 0 and 1 at each of the three map levels.
- Scope excluded: the vote maps of `eth_id_to_deposit_votes`, `validator_set_signatures` and
  `validator_set_finalized_votes` (still refused); whether #115 holds the same rows as the crate
  after the same actions; B-trees of height 2 or more; the buffered instances; bytes mode. No
  byte-window or gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-withdrawal-finalized-votes-rmp/verify.py          # compare
python3 research/work-items/RE-011-i3917-bridge-withdrawal-finalized-votes-rmp/verify.py --write  # regenerate
cd src/bridge && CARGO_TARGET_DIR=../../work/target-bridge \
  cargo +1.95.0 test --offline --locked --test state_rmp_emulated
```

About 2 minutes. Static only; the node is not executed. `verify.py` imports the machine, state
and map placement of `RE-011-i3917-bridge-withdrawal-signatures-rmp` (`run_with`, `put_map`);
only the allocator entry points and libc memcpy/memmove/memset are served by Python, and every run
must free each block it allocated. `offline.log` holds the outputs and the Rust mutation runs.

## Evidence

Joins checked from ELF bytes by `verify.py`: 10 call targets from `0x44d2674` -> `0x44f7b50` to
`0x415e49a` -> `0x41d0200`, the tail jump `0x44f7b8c` -> `0x3683bd0`, the operands `0x416279f`
(row stride 0x68), `0x41627ab` (state at row +0x20), `0x367e7e2` `cmpb $1,0x20(%r15)`, `0x367e893`
`lea 0x21(%r15)` (Q hash), `0x414b851` (vts stride 0x60), `0x414b85e` (ValueState at vts row
+0x20), `0x414ba07`/`0x414ba0c` (66-byte buffer, 32 bytes to `to_hex_raw`), `0x415e3a1` (vks
stride 0x20), and the literals `qst`, `vts`, `Q`, `N`, `vks`, `hvs`, `withdrawal_finalized_votes`.

Observations (from the interpreted rows):

1. `i` is an array of `[key, state]` pairs; rows of 0x68 bytes with the key `{u, n}` at +0 (as in
   `withdrawal_signatures`) and the `UniqueKeyState` at +0x20.
2. `UniqueKeyState` (0x48): `vts` (L1Map) at +0, `qst` tag byte at +0x20 (1 writes `"N"`, 0 writes
   `{"Q": hash}` with the hash at +0x21), written `{qst, vts}`. The field order differs from the
   `withdrawal_signatures` state (tag word at +0, `vts` at +0x28).
3. Votes are 32-byte hashes written as `0x` and 64 hex digits in byte order (impl-serde `H256`).
4. `vts` row (0x60): hash at +0, ValueState at +0x20 (`vks` +0, `hvs` +0x20), written `{vks, hvs}`.
5. `vks` rows are 0x20 bytes: the 32-byte voter key (`0x` and 64 hex digits) and a unit value,
   written `[key, nil]`.
6. With one `hvs` row (zero-sized rows) `0x412c4c0` returns result word `0x8000000000000000` in both
   modes (`controls.tsv`), as `0x4191d40` does for `withdrawal_signatures`: no row can be written.
7. B-tree nodes, found by interpretation (of the six orders, the one giving the deque bytes at
   height 0 and 1): outer: keys +0, parent +0x160, values +0x168, parent index +0x480, length
   +0x482, edges +0x488; `vts`: values +0, keys +0x2c0, parent +0x420, parent index +0x428, length
   +0x42a, edges +0x430; `vks`: keys +0, parent +0x160, parent index +0x168, length +0x16a, edges
   +0x170 (unit values take no room).

Table (`oracle.tsv`, 62 rows, 31 per mode): no rows (deque and tree), a key with no votes, 11 single
votes over every integer width of the nonce, hashes and voters of all zero and all 0xff bytes, 3
voters, a quorum, a quorum on another hash, two hashes, a `vts` tree of 13 hashes, 3 and 12 keys as
deque and tree, 23 keys as tree, 70 voters as a `vks` tree, 64 as a deque, wrapped `vks` and outer
deques, and one state that also sets every member of the state-rmp row `full`.

Target byte-patch controls (`controls.tsv`, of the 58 rows with rows): row stride `0x41627a2`
(52 stop), `qst` test `0x367e7e6` (58 change), Q hash offset `0x367e896` (4 change: the two quorum
rows per mode), ValueState offset `0x414b862` (54), vote hash length `0x414ba0d` (56), voter key
length `0x41cf92d` (56); and the hvs row error above.

## Implementation and comparison

- `src/bridge/src/state_rmp.rs`: the vote-map writer is generic, `encode_request_vote_map` over
  `UniqueKeyState<V, S>` with `VoteRmp` for `WithdrawalVote`, `[u8; 32]` (H256), `[u8; 65]`
  (signature) and `()` (nil). `FinalizedVoteState = UniqueKeyState<[u8; 32], ()>`;
  `withdrawal_finalized_vote_rows` joins the crate's `withdrawal_finalized_votes`, and
  `encode_bridge2_msgpack` writes the map.
- Join (inference, not checked against #115 actions): one row per request of the crate's map, the
  hashes and their voters in key order, `qst` always `N`. The crate keeps no quorum status: the vote
  that completes a quorum removes the request (`Bridge2State::vote_withdrawal_finalized`).
- `src/bridge/tests/state_rmp_emulated.rs`: every row (62/62) equals the empty state's bytes with
  the map replaced by `encode_request_vote_map`; the 54 rows the crate can hold (no `Q`) are also
  built as crate state and encoded whole, and the join gives back the same rows. Controls: the
  other mode, a changed hash, a changed voter and a `Q` status each change the bytes. Rust
  mutations (H256 reversed, unit as an empty array, `Q` in the join, voters in reverse order, and
  the nine of the `withdrawal_signatures` packet rerun on the shared writer) each fail
  (`offline.log`).

## Results and limitations

- 62/62 interpreted rows equal in Rust (54/54 also through the crate state); 6/6 target controls
  change or stop rows and the hvs row fails as shown; 13/13 Rust mutations detected.
- Not covered: the vote maps of `eth_id_to_deposit_votes`, `validator_set_signatures` and
  `validator_set_finalized_votes`; whether #115 drops the row when the quorum is reached as the crate
  does; B-trees of height 2 or more.
- No gate change requested.

Next question: the `validator_set_signatures` vote map (`0x36842c0` -> `0x4160910` -> `0x36811f0`,
`u64` keys, 48-byte rows), joined to the crate's `validator_set_signatures` (`SignatureRound`).
