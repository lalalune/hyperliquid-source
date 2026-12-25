# RE-002 #11389 · First-band readers of the Exchange Locus.ust entry and the EVM user-state pair, 0x1dcfff0, 0x1dd2b70 and 0x1e7f640

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing captured is run.

## Result

- `[0x1dcfff0, 0x1dd041e)` (1,070 B), serde_json 1.0.154 `SeqAccess<StrRead>::next_element_seed` of the pair
  `(User, UserState)`: equal to #115 outside its relocation fields (962 bytes outside, all equal; 966 raw-equal
  before placement). Its calls resolve to the hex address reader 0x1e3e180, `has_next_element` 0x1dbe700 and the
  UserState reader 0x1e7f640 (call at 0x1dd0293).
- `[0x1dd2b70, 0x1dd2f5d)` (1,005 B), the same seed for `(User, EvmUserState)`: equal to #115 outside its relocation
  fields. Its value call resolves to 0x1f16c30, the EvmUserState reader that the struct-readers packet matched
  (its model `at_1f16c30::EvmUserState`). It is called from 0x280ef76. Component `foundation` (the component of its registered value reader 0x1f16c30),
  dependency `vendored-crates`.
- `[0x1e7f640, 0x1e8069c)` (4,188 B), the derived UserState reader (`deserialize_struct` with the visitor inlined):
  **unmatched same-extent candidate**. Same length; 8 of 3,872 bytes outside relocation fields differ, at +0x1d7,
  +0x1f7, +0x3fa, +0x5e3, +0x8b4, +0x9e8, +0xaa8, +0xad4. Each exchanges the stack displacements 0x80 and 0x88 of
  two presence flags. This is the same difference that
  [RE-001-node115-l1-ust-row](../RE-001-node115-l1-ust-row/README.md) records for the second-band twin 0x40630d0.

All numbers are in [offline.log](offline.log) (two clean builds, replay, register, tests). Registered in
`research/byte-windows/vendored-p05-ust-row-first.json` under component `exchange`, the owner of the 0x3f726a0 /
0x40630d0 twins. The pair seed carries dependency `vendored-crates` (generic serde_json code), as 0x3f726a0 does.

## Method

The two functions are the first-band (0x1e..) copies of the second-band pair 0x3f726a0 / 0x40630d0 of
RE-001-node115-l1-ust-row. That packet builds the
[RE-002-node115-elf-json-struct-readers](../RE-002-node115-elf-json-struct-readers/README.md) harness with
`--features second`, which adds the two never-inlined users of the io::Error drop. This packet is the same harness in
**first** mode (no such users). The UserState model of RE-001-node115-l1-ust-row (`row.rs`, unchanged) and the
UserAbstraction enum of RE-002-node115-serde-user-abstraction are appended to `src/first.rs`, and
`at_40630d0::UserState` is added to its `readers!` list. A second visitor takes the address of
`next_element::<(New<Hash<20>>, at_1f16c30::EvmUserState)>`, the harness's existing EvmUserState model. Without the extra io::Error users the two functions come
out 46 and 62 bytes shorter, at exactly the #115 first-band lengths (1,070 and 4,188). `src/`, `Cargo.toml` and
`Cargo.lock` are otherwise copies of the struct-readers harness.

[replay.py](replay.py) uses the matcher of the struct-readers packet. For 0x1e7f640, it resolves the relocation
fields on a copy of the body whose 8 differing bytes come from #115, and records those bytes in records.json
(`mismatch_outside`). It does not hide them, and the window is not called matched.

## Assumptions and limits

- The hash, time parser and `New<Hash<20>>` are the stand-ins of the earlier packets. The field types and order are
  the ones RE-001-node115-l1-ust-row read from #115, not recovered source.
- Relocation operands are read from #115 and checked by the matcher. Nothing is linked. LSDAs and unwind are not
  compared here.
- Scratch variants of the UserState model (container-level `serde(default)`, transparent newtypes on C, P, no, R/r)
  did not change the 8-byte difference. They are not committed as evidence.
- Only the three windows above are credited. Other functions of this build get no credit here. No gate change.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-vendored-p05-ust-row-first
for d in work/p05-ur-a work/p05-ur-b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/replay.py" work/p05-ur-a work/p05-ur-b
python3 -B "$p/register.py"
python3 -B -m unittest -v tests/test_vendored_p05_ust_row_first_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
