# RE-011 #3917: Bridge2 `withdrawal_signatures` vote map, interpreted from #115 serializer 0x44d2370

- Component ID: `bridge` (issue #3917; first tracker vote map (`i`) that the Rust Bridge2 state
  encoder writes row by row)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `f1f5ddf047` plus the open `RE-011-i3917-bridge-state-rmp`
  revision 2 commit; no reference source copied
- Claim status: interpreted behavior (target bytes run by `tools/x86_115.py`); a Rust encoder
  compared byte for byte with every interpreted row; the join to the crate's state is an inference
  (below)
- Scope included: `0x44d2370` with rows in the vote map of `withdrawal_signatures` (state +0x80,
  map at +0x98), and the 78 FDEs reached (`functions.tsv`): field writer `0x44fb690` -> tracker
  `0x3683980` -> `collect_seq` `0x4186fd0` (key `0x41d30c0`, `UniqueKeyState` `0x3680740`) ->
  `vts` `0x414da30` (vote `0x44d6240`, ValueState `0x41d0c00` -> `0x36799d0`) -> `vks` `0x4153060`
  (key `0x41cf830`, signature `0x41cefc0` -> `0x46e1500`, U256 `0x41fa1b0`) and `hvs` `0x4191d40`;
  deques, wrapped deques and B-trees of height 0 and 1 at each of the three map levels.
- Scope excluded: the other four tracker vote maps (still refused by the encoder); whether #115
  holds the same rows as the crate after the same actions (the join below); B-trees of height 2 or
  more; the buffered (`Serializer<Vec<u8>>`) instances; bytes mode. No byte-window or gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-withdrawal-signatures-rmp/verify.py          # compare
python3 research/work-items/RE-011-i3917-bridge-withdrawal-signatures-rmp/verify.py --write  # regenerate
cd src/bridge && CARGO_TARGET_DIR=../../work/target-bridge \
  cargo +1.95.0 test --offline --locked --test state_rmp_emulated
```

About 2 minutes. Static only; the node is not executed. `verify.py` imports the state layout,
allocator hooks and B-tree builder of `RE-011-i3917-bridge-state-rmp` (which imports the `dvp` and
`dvs` packets); only the allocator entry points and libc memcpy/memmove/memset are served by
Python, and every run must free each block it allocated. `offline.log` holds the outputs and the
Rust mutation runs.

## Evidence

Joins checked from ELF bytes by `verify.py` (`CALLS`, `OPERANDS`, `LITERALS`): 15 call targets from
`0x44d2658` -> `0x44fb690` down to `0x46e15e7` -> `0x41fa1b0`, the tail jump `0x44fb6cc` ->
`0x3683980`, the operands `0x41871af` `lea 0x68(%rbx)` (row stride), `0x41871bb` `lea 0x20(%rbx)`
(state at row +0x20), `0x36807da` `cmpl $1,(%r15)`, `0x3680853` `lea 8(%r15)`, `0x36808b9`
`mov 0x28(%r15)`, `0x44d62d2` `lea 8(%r15)` (destination), `0x44d630e` `mov (%r15)` (usd),
`0x41cf927`/`0x41cf92c` (66-byte buffer, 32 bytes to `to_hex_raw`), `0x46e15db` `lea 0x20(%r15)`
(s), `0x46e15f3` `movzbl 0x40(%r15)` (v), `0x4191eaa` (hvs stride 0x48), `0x4153231`/`0x415323d`
(vks stride 0x68, signature at +0x20), and the key literals `qst`, `vts`, `Q`, `N`, `vks`, `hvs`,
`destination`, `usd`, `r`, `s`, `v`, `withdrawal_signatures`. The quorum store `0x368b49d`
(`movq $0,(%r12)` then 32 bytes to `+8`) writes `qst` = `Q` with the vote.

Observations (from the interpreted rows):

1. `i` is an array of `[key, state]` pairs. Row (0x68 bytes): key `{u, n}` at +0 (`n` u64 +0,
   `u` 20 bytes +8, written `u` then `n`, as in `finished_withdrawal_to_time`), `UniqueKeyState` at
   +0x20.
2. `UniqueKeyState` (0x48): `qst` tag word at +0 (1 writes the string `N`; 0 writes the one-entry
   map `{"Q": vote}` in both modes) with the vote at +8, then `vts` (L1Map) at +0x28. Written
   `{qst, vts}` (`0x82`/`0x92`).
3. Vote (0x20): `usd` u64 at +0, `destination` 20 bytes at +8, written `{destination, usd}`
   (destination as `0x` and 40 hex digits, usd as the smallest rmp unsigned).
4. `vts` row (0x60): vote at +0, ValueState at +0x20: `vks` at +0, `hvs` at +0x20, written
   `{vks, hvs}`.
5. `vks` row (0x68): 32-byte key at +0 written as `0x` and 64 hex digits; signature (0x48) at +0x20
   written `{r, s, v}` (`0x83`/`0x93`): `r` (+0) and `s` (+0x20) are U256 values stored as
   little-endian limbs and written as `0x` with the big-endian value in lowercase hex without leading
   zeros (`0x0` for zero, `0x1`, `0x10`, 64 digits for 2^256-1); `v` (+0x40) a byte as rmp unsigned.
   These 65 bytes are the crate's `[u8; 65]` signature record (r and s little endian, then v).
6. `hvs` rows are 0x48 bytes; with one row `0x4191d40` writes the pair header and returns an error
   (result word `0x8000000000000000` in both modes, `controls.tsv`), consistent with the
   uninhabited `hard_quorum_policy::NoVoter` key named in `RE-011-i3917-bridge-signature-trackers`.
7. B-tree nodes, found by interpretation (of the six orders of keys, values and parent, one gives
   the bytes of the same rows written as a deque, for height 0 and height 1): outer and `vks`: keys
   +0 (11 x 0x20), parent +0x160, values +0x168 (11 x 0x48), parent index +0x480, length +0x482,
   edges +0x488; `vts`: values +0 (11 x 0x40), keys +0x2c0, parent +0x420, parent index +0x428,
   length +0x42a, edges +0x430 (values first).

Table (`oracle.tsv`, 70 rows, 35 per mode): no rows (deque and tree), a key with no votes, 11
signatures with every integer width of usd and nonce, 6 special signatures (r = s = 0, 1, 2^256-1,
top bit set, ascending limbs, v = 255), a quorum of 3, a quorum on another vote, two votes, `vts`
trees of 2 and 13 votes, 3 and 12 keys as deque and tree, 23 keys as tree, 70 signers as a `vks`
tree, 64 signers as a deque, wrapped `vks` and outer deques, and one state that also sets every
member of the state-rmp row `full`.

Target byte-patch controls (`controls.tsv`, of the 66 rows with rows): row stride `0x41871b2`
0x68 -> 0x60 (60 stop), `qst` test `0x36807dd` 1 -> 0 (66 change), destination `0x44d62d5` +8 ->
+0x10 (64), signer key length `0x41cf92d` 0x20 -> 0x1f (64), `v` offset `0x46e15f7` (64), signature
at vks row `0x4153240` +0x20 -> +0x28 (62); and the hvs row error above.

## Implementation and comparison

- `src/bridge/src/state_rmp.rs`: `WithdrawalVote`, `WithdrawalSignatureState { qst, vts }`,
  `encode_withdrawal_signature_map` (the #115 rows) and `withdrawal_signature_rows` (the join from
  the crate). `encode_bridge2_msgpack` now writes this map and accepts pending withdrawals; it
  refuses rows in the other four vote maps, a signature row without a pending withdrawal and a
  pending withdrawal without a signature row.
- Join (inference, not checked against #115 actions): one row per key of the crate's
  `withdrawal_signatures`; `qst` is `Q(vote)` once the pending withdrawal is `signed` (the store at
  `0x368b49d`), `N` before; `vts` holds the pending withdrawal's vote with the crate's signatures,
  or nothing while there are none. The crate refuses signatures for any other destination or amount,
  so it never holds a second vote.
- `src/bridge/tests/state_rmp_emulated.rs`: every row (70/70) equals the empty state's bytes with
  the map replaced by `encode_withdrawal_signature_map`; the 54 rows the crate can hold are also
  built as crate state (`pending_withdrawals`, `withdrawal_signatures`) and encoded whole, and the
  join gives back the same #115 rows. Controls: the other mode, r/s swapped, v changed, a signer
  key changed, and N for Q each change the bytes. Nine Rust mutations (U256 leading zeros, Q
  without its map, N as nil, r from bytes 32..64, hvs as nil, 20-byte signer key, usd before
  destination, Q before the quorum, a vote row without signatures) each fail (`offline.log`).

## Results and limitations

- 70/70 interpreted rows equal in Rust (54/54 also through the crate state); 6/6 target controls
  change or stop rows and the hvs row fails as shown; 9/9 Rust mutations detected.
- Not covered: the vote maps of `eth_id_to_deposit_votes`, `withdrawal_finalized_votes`,
  `validator_set_signatures` and `validator_set_finalized_votes`; whether #115 creates the row with
  an empty `vts` at the withdrawal request and drops it at finalization as the crate does; B-trees of
  height 2 or more.
- No gate change requested.

Next question: the `withdrawal_finalized_votes` vote map (`0x3683bd0` -> `0x41625c0` ->
`0x367e750`, H256 votes), joined to the crate's `withdrawal_finalized_votes`
(`BTreeMap<key, BTreeMap<tx hash, voters>>`).
