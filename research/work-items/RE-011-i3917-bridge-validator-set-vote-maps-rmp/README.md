# RE-011 #3917: Bridge2 `validator_set_signatures` and `validator_set_finalized_votes` vote maps, interpreted from #115 serializer 0x44d2370

- Component ID: `bridge` (issue #3917; the third and fourth tracker vote maps (`i`) that the Rust
  Bridge2 state encoder writes row by row)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: on top of `RE-011-i3917-bridge-withdrawal-finalized-votes-rmp`
  (merged in #12774); no reference source copied
- Claim status: interpreted behavior (target bytes run by `tools/x86_115.py`); a Rust encoder
  compared byte for byte with every interpreted row; the join to the crate's state is partly an
  inference (below)
- Scope included: `0x44d2370` with rows in the vote maps of `validator_set_signatures` (`vss`, state
  +0xf0, map at +0x108) and `validator_set_finalized_votes` (`vsf`, state +0x128, map at +0x140),
  and the 87 FDEs reached (`functions.tsv`): field writers `0x44f78f0` / `0x44f85b0` -> trackers
  `0x36842c0` / `0x3685e30` -> `collect_seq` `0x4160910` / `0x41964c0` (key `0x41ce7d0`,
  `UniqueKeyState` `0x36811f0` / `0x367ee80`) -> `vts` `0x4170970` / `0x416d870` (unit vote
  `0x41d0200`; ValueState `0x41d0c00` -> `0x36799d0` with signatures / `0x41d1590` -> `0x367b220`
  with unit values); deques, wrapped deques and B-trees of height 0 and 1 at the outer and `vks`
  levels, a deque, a wrapped deque and a one-row B-tree at the `vts` level.
- Scope excluded: the vote map of `eth_id_to_deposit_votes` (still refused); whether #115 holds the
  same rows as the crate after the same actions; the `vsf` quorum store; B-trees of height 2 or
  more; the buffered (`len > u32::MAX`) path of `0x4160910` / `0x41964c0`; bytes mode. No
  byte-window or gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-validator-set-vote-maps-rmp/verify.py          # compare
python3 research/work-items/RE-011-i3917-bridge-validator-set-vote-maps-rmp/verify.py --write  # regenerate
cd src/bridge && CARGO_TARGET_DIR=../../work/target-bridge \
  cargo +1.95.0 test --offline --locked --test state_rmp_emulated
```

About 2 minutes. Static only; the node is not executed. `verify.py` imports the machine, state
and map placement of `RE-011-i3917-bridge-withdrawal-signatures-rmp` (`run_with`, `put_map`);
only the allocator entry points and libc memcpy/memmove/memset are served by Python, and every run
must free each block it allocated. `offline.log` holds the outputs and the Rust mutation runs.

## Evidence

Joins checked from ELF bytes by `verify.py`: 19 call targets (`0x44d26ac` -> `0x44f78f0`,
`0x44d26c8` -> `0x44f85b0`, down to `0x41d1664` -> `0x367b220`, and `0x44d6fbe` -> `0x368e2e0`),
the tail jumps `0x44f792c` -> `0x36842c0` and `0x44f85ec` -> `0x3685e30`, the operands
`0x368447c`/`0x3684480` (`lea (%rdx,%rdx,2)`, `shl $4`: row stride 0x30), `0x4160aef` and
`0x419669f` (`lea 0x30(%rax)`, iterator stride), `0x4160afb` and `0x41966ab` (`lea 8(%rax)`: state
at row +8), `0x3681280` and `0x367ef10` (`cmpb $1,0x20(%r15)`), `0x36812b9` and `0x367ef49`
(`lea 0x21(%r15)`: the `Q` payload pointer), `0x4170b3b` and `0x416da3b` (`lea 0x40(%rax)`: `vts`
stride), `0x368e9b9` `cmpb $0,0x20(%r15)` and `0x368ea2d` `movb $0,0x20(%r15)` in the `vss` vote
`0x368e2e0`, and the literals `qst`, `vts`, `Q`, `N`, `vks`, `hvs`, `validator_set_signatures`,
`validator_set_finalized_votes`.

Observations (from the interpreted rows unless marked as read from code):

1. Both `i` maps are arrays of `[epoch, state]` pairs; rows of 0x30 bytes with the `u64` epoch at
   +0, written as a MessagePack unsigned integer, and the `UniqueKeyState` (0x28 bytes) at +8.
2. `UniqueKeyState`: `vts` (L1Map) at +0 and the `qst` tag byte at +0x20, written `{qst, vts}`;
   tag 1 writes `"N"`, tag 0 writes `{"Q": nil}`. The vote type is `()` (zero-sized; the `Q`
   payload pointer `+0x21` points at nothing).
3. A `vts` row is 0x40 bytes: the unit vote (no bytes) and the ValueState at +0, written
   `[nil, {vks, hvs}]`. With one possible vote, `vts` has at most one row.
4. `vss` `vks` rows are those of `withdrawal_signatures` (32-byte key, 65-byte signature `{r, s, v}`,
   rows of 0x68); `vsf` `vks` rows are those of `withdrawal_finalized_votes` (32-byte key, written
   `[key, nil]`, rows of 0x20). `hvs` is empty in every row (any row fails, as in those packets).
5. Outer B-tree node, for both maps (of the six orders of keys, parent and values only this one
   gives the deque bytes at height 0 and 1; the other five differ or stop, `controls.tsv`): parent
   +0, keys +8, values +0x60, parent index +0x218, length +0x21a, edges +0x220. `vts` node: values
   +0, length +0x2ca (the order with the parent first gives other bytes); its parent and
   parent-index offsets are not exercised.
6. Read from code: the `vss` vote `0x368e2e0` (called from SignValidatorSetUpdate `0x44d69f0` at
   `0x44d6fbe`) tests the tag (`0x368e9b9`) and, when the vote completes a quorum that did not hold
   before (`0x3686d90` before and after the insert `0x3cddd50`), stores tag 0 (`0x368ea2d`): `Q` is
   the decided round. The `vsf` store was not found in `0x44d7f10` or its direct callees.

Table (`oracle.tsv`, 122 rows: 64 `vss`, 58 `vsf`, half per mode): no rows (deque and tree), an
open round (no `vts` row), a decided round with no `vts` row, one value per integer width of the
epoch, three special signatures (`vss`), 3 values, a decided round, a `vts` tree, a wrapped `vts`,
3 and 12 epochs as deque and tree, 23 epochs as tree, 70 values as a `vks` tree, 64 as a deque, a
wrapped `vks`, a wrapped outer deque, and one state that also sets every member of the state-rmp
row `full`.

Target byte-patch controls (`controls.tsv`, over the 114 rows with rows of either map; each patch
reaches only the rows of its map): iterator stride (`vss` 54 stop, `vsf` 48 stop), state offset
(`vss` 2 change 50 stop, `vsf` 2 change 44 stop), `qst` test (`vss` 60 change, `vsf` 54 change),
`vts` stride (54 / 48 stop); and the twelve node-order rows above.

## Implementation and comparison

- `src/bridge/src/state_rmp.rs`: the vote-map writer becomes `encode_vote_map` over a row key
  `VoteMapKey` (`BridgeRequestKey` `{u, n}` as `0x41d30c0`, `u64` as `0x41ce7d0`);
  `encode_request_vote_map` stays as a wrapper. `ValidatorSetSignatureState =
  UniqueKeyState<(), [u8; 65]>` and `ValidatorSetVoteState = UniqueKeyState<(), ()>`;
  `validator_set_signature_rows` and `validator_set_finalized_vote_rows` join the crate's
  `SignatureRound` / `EpochVotes`, and `encode_bridge2_msgpack` writes both maps instead of
  refusing them. Only rows of `eth_id_to_deposit_votes` are still refused.
- Join: one row per epoch of the crate's map; `qst` is `Q` when `decided` (for `vss` this is the
  tag `0x368e2e0` stores at the quorum, observation 6; for `vsf` an inference); `vts` holds the one
  unit vote with the signatures or voters in key order, or nothing while there are none (a round
  opened by `0x3688f90` holds none; that `0x3688f90` writes an empty `vts` is not checked here).
- `src/bridge/tests/state_rmp_emulated.rs`: every row (122/122) equals the empty state's bytes
  with the map replaced by `encode_vote_map`; the 106 rows the crate can hold (no `vts` row
  without values) are also built as crate state, give back the same rows through the join, and are
  encoded whole. Controls: the other mode, a changed epoch, a toggled `qst`, a changed voter key, a
  `vts` row added or dropped, and (for `vss`) a changed `v` each change the bytes. Rust mutations
  (epoch as a string, `qst` always `N` in either join, a `vts` row kept without signatures,
  voters in reverse order, unit written as an empty array, `vss` map written empty) each fail
  (`offline.log`).

## Results and limitations

- 122/122 interpreted rows equal in Rust (106/106 also through the crate state); 8/8 target
  controls change or stop rows of their map, and only the one node order gives the deque bytes;
  7/7 Rust mutations detected.
- Not covered: the vote map of `eth_id_to_deposit_votes`; the `vsf` quorum store; whether #115
  keeps exactly the crate's rows after the same actions (for example which rounds `0x368a570`
  drops); B-trees of height 2 or more.
- No gate change requested.

Next question: the `eth_id_to_deposit_votes` vote map (`0x3685970`), joined to the crate's
`DepositTracker` (reuse the layouts of `RE-009-i3923-deposit-recheck-credit-115`).
