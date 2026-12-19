# RE-011 #3917: whole Bridge2 state MessagePack bytes from the #115 serializer 0x44d2370

- Component ID: `bridge` (issue #3917; joins the `dvp`, `dvs` and `lfd` member writers and the
  remaining scalar members into one Rust encoder of the Bridge2 state)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: revision 1 on base `d651bf0d8e` plus the `dvs` commit (both
  merged in PR #12379); revision 2 (finished maps) on base `a9b5a57ccc`; no reference source copied
- Claim status: interpreted behavior (the target bytes run by `tools/x86_115.py`); a Rust encoder
  compared byte for byte with every interpreted row
- Scope included: `0x44d2370` and the 67 other FDEs it reaches on these states (`functions.tsv`):
  the five tracker serializers (`0x3685970`, `0x3683980`, `0x3683bd0`, `0x36842c0`, `0x3685e30`) with
  their empty `collect_seq` paths, the deposit tracker `hsc` writer `0x420ccf0`, the finished-deposit
  and finished-withdrawal sequence writers (`0x41682a0`, `0x44f7d10` -> `0x413b390`) with rows, `dvp`
  (`0x413b940`), the f64 writer `0x4199450` (`dvpd`), `dvs` (`0x3c6f090`), `lfd` (`0x44f9a70`),
  `bal` (`0x44fb970`), `last_pruned_deposit_block_number` (`0x44f6710`), `oaw` (`0x44fb6f0`) and `r`
  (`0x44f9bd0`), with rmp, chrono and core::fmt below them.
- Scope excluded: rows in the five tracker vote maps (`i`) (run empty, in both the deque and the
  B-tree form); whether #115 keeps the finished rows in the key order the crate's `Ord` gives
  (the serializer only iterates; the rows are placed in that order); B-trees of height 2 or more; the
  allocator and libc memory functions (served by Python as in `RE-011-i3917-bridge-dvp-rmp`, whose
  `verify.py` this one imports, with the B-tree builder of `RE-011-i3917-bridge-dvs-rmp`); the
  serializer's bytes mode (0 in every row); what `dvpd`, `oaw`, `r` and the tracker names mean.
  No byte-window or gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-state-rmp/verify.py          # compare
python3 research/work-items/RE-011-i3917-bridge-state-rmp/verify.py --write  # regenerate
cd src/bridge && CARGO_TARGET_DIR=../../work/target-bridge \
  cargo +1.95.0 test --offline --locked --test state_rmp_emulated
```

About 45 s. Static only; the node is not executed. `offline.log` holds the outputs, the target
byte-patch controls, nine Rust mutation runs and the hl-node tests run after the type change of
`oaw` (revision 1).

## Evidence

Joins checked from ELF bytes by `verify.py`: the 15 call targets of `0x44d2370` (`0x44d240e` ->
`0x3685970` ... `0x44d2744` -> `0x44f9bd0`), `0x44d25d0` `movsd 0x1c0(%r14),%xmm0` before the call
`0x44d25df` -> `0x4199450`, `0x44d2717` `movl 0x1e4(%r14),%r8d` before `0x44d2730` -> `0x44fb6f0`,
`0x44fb73a` `or $0xc2,%bpl`, `0x419947a` `movb $0xcb`, `0x41995eb` `bswap %rcx`, `0x3685a50`
`lea 0x38(%r15),%rsi` before `0x420ccf0`, whose two calls `0x420cd97` and `0x420cde0` go to
`0x4199450`, and the key literals `r`, `c`, `b`, `i`, `a`, `dvpd`, `oaw`, `bal`.

Observations:

1. The state is a 15-entry map (`0x8f`) with keys in struct-map mode, otherwise a 15-element
   array (`0x9f`), in the order `eth_id_to_deposit_votes`, `finished_deposits_data`, `dvp`,
   `dvpd`, `dvs`, `lfd`, `withdrawal_signatures`, `withdrawal_finalized_votes`,
   `finished_withdrawal_to_time`, `validator_set_signatures`, `validator_set_finalized_votes`,
   `bal`, `last_pruned_deposit_block_number`, `oaw`, `r`.
2. `dvpd` (+0x1c0) and both `hsc` values go through `0x4199450`: always `0xcb` and the 64 bits in
   big-endian order. No narrowing to `f32`, NaN payloads (`0x7ff0000000000001`,
   `0xfff8deadbeef0001`) and `-0.0` are kept.
3. `oaw` (+0x1e4) is a bool: `0x44fb6f0` writes `0xc2 | low byte` (rmp `write_bool`). The three
   bytes after it are `0xee` in every run and never change the output. The Rust state had a `u32`.
4. `r` (+0): tag word 1 is a struct variant written as `{"c": {"i": u64 +8, "a": u64 +0x10}}`
   (`81 a1 63` then `82 a1 69 .. a1 61 ..`, or `92 .. ..` without keys); any other tag is the unit
   variant written as the string `"b"`.
5. Each tracker is `{name, hsc, i}` (`0x83`/`0x93`): `name` is the String at tracker +0. In the
   deposit tracker (+0x18) `hsc` is `{q, i}` (`0x82`/`0x92`) with `q` at state +0x50 (the crate's
   `member_fraction`) and `i` at +0x58; in the other four it is an empty array. An empty vote map
   is `0x90` in either form.
6. `lfd` absent is `0xc0`; `bal` and `last_pruned_deposit_block_number` are rmp unsigned integers
   of the smallest width.
7. `finished_deposits_data` (+0x160) is an array of `[key, value]` pairs (`0x92`), not a map. Row
   (0x68 bytes): `EthEventId` at +0 (b +0, t +8, i +0x10, h +0x18, e +0x38, written as in `dvp`),
   then `s` (usd, u64) +0x40, `t` (time, 12 bytes) +0x48, `u` (user, 20 bytes) +0x54. The value is
   written `{u, s, t}` (`0x83`/`0x93`), `u` as `0x` and 40 hex digits, `t` as the chrono text.
   B-tree node: keys +0 (11 x 64), parent +0x2c0, values +0x2c8 (11 x 40), parent index +0x480,
   length +0x482, leaf size and child edges +0x488.
8. `finished_withdrawal_to_time` (+0x1a0) is an array of `[{u, n}, time]` pairs. Row (0x30 bytes):
   `n` (nonce, u64) +0, `u` (user) +8, four unread bytes, time +0x20. The key is written `u` then
   `n` (`0x82`/`0x92`). B-tree node: keys +0 (11 x 32), parent +0x160, values +0x168 (11 x 12),
   parent index +0x1ec, length +0x1ee, leaf size and child edges +0x1f0. Both node layouts were
   found by interpretation: of the six orders of keys, values and parent, one reads the keys and
   values written; the height-1 trees then pin the parent and edge offsets.

Table (`oracle.tsv`, 174 rows, 87 per mode): empty states in both empty-map forms, 13 `dvpd` bit
patterns, 7 `hsc` pairs, 11 `bal`/`last_pruned_deposit_block_number` widths, `oaw` true, 11 `r`
values, 6 `lfd` times, 8 tracker-name sets (empty, 1, 23, 31, 32, 255, 256 bytes and non-ASCII),
3 `dvp` lengths, `dvs` with 1, 3 and 12 rows as deque and as B-tree (12 rows: internal root), both
finished maps with 1, 3, 12 and 23 rows as deque and as B-tree plus one wrapped deque each (event
tags 0 to 5, integer widths up to `u64::MAX`, leap-second and negative-year times), and one state
with every member set.

Target byte-patch controls (`controls.tsv`): `dvpd` displacement `0x44d25d5` 0xc0 -> 0xc8 (46 rows
change), f64 marker `0x419947d` 0xcb -> 0xca (138 change), bool marker `0x44fb73d` 0xc2 -> 0xc0
(all), `r` variant test `0x44f9c16` `jne` -> `je` (all), `hsc` offset `0x3685a53` 0x38 -> 0x40 (22),
finished-deposit first-slice stride `0x44d250a` 0x68 -> 0x60 (both wrapped rows stop), finished
withdrawal first-slice stride `0x44f7dd6` `shl $4` -> `$3` (both wrapped rows change). Counts per
control are in `controls.tsv` (of 174 rows).

## Implementation and comparison

- `src/bridge/src/state_rmp.rs` (new, MIT): `put_f64`, `StateR { B, C { i, a } }` and
  `encode_bridge2_msgpack(&Bridge2State, named) -> Option<Vec<u8>>`, which writes the finished
  maps from `finished_deposits_data` and `finished_withdrawal_to_time` (revision 2) and refuses a
  state whose tracker vote maps hold rows.
- `Bridge2State` gains `dvp`, `dvpd`, `dvs`, `lfd`, `r` and `tracker_names`; `oaw` becomes `bool`;
  `DepositTracker` gains `hsc_i` (+0x58). Nothing in the crate changes the new members yet; their
  initial values in #115 are not established (the Rust defaults are empty, 0.0, `None`, `B`, "").
- `src/hl-node`: the local ledger keeps its `u32` row for `oaw` (now 0 or 1); the new members are
  not stored in the ledger.
- `src/bridge/tests/state_rmp_emulated.rs`: 174/174 rows byte-equal; every member varies in some
  row (finished trees of height 1 and wrapped deques included); a changed usd changes every row
  with finished deposits; controls: the other mode changes every row, `dvpd` keeps `0xcb` with 64 bits in more than 50 named
  rows whose value an `f32` would hold exactly, swapping the `hsc` pair changes every row where
  they differ. Rust mutations (`0xca` marker, inverted bool, swapped `hsc`, `B` as nil, always map
  header, wrong tracker name, key `nonce` for `n`, event always named, rotated usd) each fail
  (`offline.log`).

## Results and limitations

- 174/174 interpreted rows equal in Rust; 7/7 target controls and 9/9 Rust mutations detected.
- Not covered: rows in the tracker vote maps, which need the `UniqueKeyState` encoders joined to
  the crate's vote maps; bytes mode; B-trees of height 2 or more; the native key order of the
  finished maps.
- No gate change requested.

Next question: the tracker vote maps (`i`), starting with the tracker whose votes carry
`{destination, usd}` (`0x3683980` -> `0x4186fd0` -> `0x3680740`, see
`RE-001-i3917-bridge-vote-tracker-serializers`), joined to the crate's withdrawal maps.
