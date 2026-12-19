# RE-011 #3917: whole Bridge2 state MessagePack bytes from the #115 serializer 0x44d2370

- Component ID: `bridge` (issue #3917; joins the `dvp`, `dvs` and `lfd` member writers and the
  remaining scalar members into one Rust encoder of the Bridge2 state)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `d651bf0d8e` (origin/main) plus the open `dvs` commit of
  PR #12379; no reference source copied
- Claim status: interpreted behavior (the target bytes run by `tools/x86_115.py`); a Rust encoder
  compared byte for byte with every interpreted row
- Scope included: `0x44d2370` and the 62 other FDEs it reaches on these states (`functions.tsv`):
  the five tracker serializers (`0x3685970`, `0x3683980`, `0x3683bd0`, `0x36842c0`, `0x3685e30`) with
  their empty `collect_seq` paths, the deposit tracker `hsc` writer `0x420ccf0`, the finished-deposit
  and finished-withdrawal sequence writers (`0x41682a0`, `0x44f7d10`) on empty maps, `dvp`
  (`0x413b940`), the f64 writer `0x4199450` (`dvpd`), `dvs` (`0x3c6f090`), `lfd` (`0x44f9a70`),
  `bal` (`0x44fb970`), `last_pruned_deposit_block_number` (`0x44f6710`), `oaw` (`0x44fb6f0`) and `r`
  (`0x44f9bd0`), with rmp, chrono and core::fmt below them.
- Scope excluded: rows in the five tracker vote maps (`i`) and in `finished_deposits_data` and
  `finished_withdrawal_to_time` (all run empty, in both the deque and the B-tree form); the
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
byte-patch controls, six Rust mutation runs and the hl-node tests run after the type change of
`oaw`.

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
6. Empty `finished_deposits_data` and `finished_withdrawal_to_time` are `0x90` in either form;
   `lfd` absent is `0xc0`; `bal` and `last_pruned_deposit_block_number` are rmp unsigned integers
   of the smallest width.

Table (`oracle.tsv`, 138 rows, 69 per mode): empty states in both empty-map forms, 13 `dvpd` bit
patterns, 7 `hsc` pairs, 11 `bal`/`last_pruned_deposit_block_number` widths, `oaw` true, 11 `r`
values, 6 `lfd` times, 8 tracker-name sets (empty, 1, 23, 31, 32, 255, 256 bytes and non-ASCII),
3 `dvp` lengths, `dvs` with 1, 3 and 12 rows as deque and as B-tree (12 rows: internal root), and
one state with every member set.

Target byte-patch controls (`controls.tsv`): `dvpd` displacement `0x44d25d5` 0xc0 -> 0xc8 (46 rows
change), f64 marker `0x419947d` 0xcb -> 0xca (138 change), bool marker `0x44fb73d` 0xc2 -> 0xc0
(138), `r` variant test `0x44f9c16` `jne` -> `je` (138), `hsc` offset `0x3685a53` 0x38 -> 0x40 (22).

## Implementation and comparison

- `src/bridge/src/state_rmp.rs` (new, MIT): `put_f64`, `StateR { B, C { i, a } }` and
  `encode_bridge2_msgpack(&Bridge2State, named) -> Option<Vec<u8>>`, which refuses a state whose
  tracker or finished maps hold rows.
- `Bridge2State` gains `dvp`, `dvpd`, `dvs`, `lfd`, `r` and `tracker_names`; `oaw` becomes `bool`;
  `DepositTracker` gains `hsc_i` (+0x58). Nothing in the crate changes the new members yet; their
  initial values in #115 are not established (the Rust defaults are empty, 0.0, `None`, `B`, "").
- `src/hl-node`: the local ledger keeps its `u32` row for `oaw` (now 0 or 1); the new members are
  not stored in the ledger.
- `src/bridge/tests/state_rmp_emulated.rs`: 138/138 rows byte-equal; every member varies in some
  row; controls: the other mode changes every row, `dvpd` keeps `0xcb` with 64 bits in more than 50 named
  rows whose value an `f32` would hold exactly, swapping the `hsc` pair changes every row where
  they differ. Rust mutations (`0xca` marker, inverted bool, swapped `hsc`, `B` as nil, always map
  header, wrong tracker name) each fail (`offline.log`).

## Results and limitations

- 138/138 interpreted rows equal in Rust; 5/5 target controls and 6/6 Rust mutations detected.
- Not covered: rows in the tracker vote maps and the finished maps, which need the
  `UniqueKeyState` and finished-row encoders joined to the crate's maps; bytes mode; B-trees of
  height 2 or more in `dvs`.
- No gate change requested.

Next question: encode the finished maps (`0x41682a0` rows of 0x68 bytes, `0x44f7d10` rows of 0x30
bytes) from `finished_deposits_data` and `finished_withdrawal_to_time` and drop their refusal.
