RE-001 (foundation part 06, #3906): drop glue of the clearinghouse state record on node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Every number below is in [offline.log](offline.log) or in [census.json](census.json).

## Result

Three complete #115 FDEs, `0x302d8a0`, `0x3f40580` and `0x44e2fc0` (679 bytes each, same shape `5e14a68839`), equal one
rustc 1.95.0 ThinLTO body of `core::ptr::drop_in_place::<Clearinghouse>` in every byte outside the relocation fields:
3 windows, 2,037 bytes, 1,785 of them raw-equal. The copies differ only in callee and GOT displacements. A one-bit flip
outside the relocation fields is refused for each window (self-test refusals 3).

## Observations (from #115)

- The body drops, in this order: a record at 0x0 (out of line, `0x3026520`), `UserStates` at 0x60 (`0x302cd20`,
  registered by RE-001-i3929-rust-core-p06-userstates-drop), `Oracle` at 0x148 (`0x302c6a0`, same packet), an L1Map at
  0x2f8 whose vector arm frees `cap * 24` bytes and whose map arm walks `dying_next` inline, a BTreeSet at 0x4c8 walked by
  `dying_next` inline, three L1Maps at 0x318, 0x338 and 0x358 (16-byte rows, `BTreeMap::drop` out of line), and last a
  tail call to the `MainOrHip3` drop at `0x3025900` for the field at 0x378 (registered by
  RE-007-node115-dex-registry-identity-batch-12).
- The string run at file offset `0x5cacdc` ends `... halted_assets override_max_signed_distances_from_oracle ...
  isolated_oracle moh struct Clearinghouse with 19 elements`; the RE-008 `Clearinghouse` has those 19 fields.

## Method

[build.py](build.py) runs the `prepare()` of RE-001-i3929-rust-core-p06-userstates-drop (the RE-008 state harness with
the #115 field orders of `UserStates` and `Oracle` and its iterator pins) and adds two edits:

1. HIP3: the `Hip3` variant of `oracle_hip3::MainOrHip3` takes the field list of the `dex::MainOrHip3` whose drop glue
   matches `0x3025900` in RE-007 batch 12 (`Box<Hip3Schema>`, `Option<StarState>`, a pair map `df` of deployer fee
   state). With the RE-008 variant the record after `moh` sits at 0x528 instead of 0x4c8.
2. PINS: the addresses of `btree_set::IntoIter<Perp>::next` and `btree_map::IntoIter<Date, AddCrossScaledVlm>::next`
   are taken, so the drops of `halted_assets` and `daily_exchange_scaled_and_raw_vlms` are inlined around a shared
   `dying_next` as in #115.

[census.py](census.py) uses the candidate search and operand check of RE-008-alt-state-type-decoders/census.py and
keeps only `drop_in_place::<alt_state_decode::oracle_hip3::Clearinghouse>`.

Negative control (offline.log): `build.py --control` (RE-008 layout, no pins) compiles the same drop to 429 bytes and
matches none of the three.

## Inference and limits

- Only the drop-relevant layout is tested (offsets, row sizes, map kinds, field order); the other field types are the
  reconstructions of RE-008 and RE-007. The `df` value type and key are the RE-007 batch 12 layout reconstruction.
- Relocation fields are masked; callee families are checked by the RE-008 operand check, not by a link. No linked image
  is claimed.
- Compiler-generated drop glue of a project type: registered as `foundation` with dependency `rust-core`, like the
  `UserStates` and `Oracle` drops. No gate changes.
- The `MainOrHip3` drop of this build (789 bytes) is not the 901-byte `0x3025900`; only the Clearinghouse drop is claimed.

## Reproduce

```sh
python3 build.py "$WORK"
python3 census.py --verify "$WORK/target/x86_64-unknown-linux-gnu/release/deps"
python3 build.py "$WORK-neg" --control
python3 census.py --probe "$WORK-neg/target/x86_64-unknown-linux-gnu/release/deps"
python3 tools/run_tests.py --only tests/test_node115_p06_clearinghouse_drop.py
```
