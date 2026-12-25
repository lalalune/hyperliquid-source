# RE-002 #11389 · revm-context 41.0.0 `JournalInner::create_account_checkpoint` (0x43234e0) with foldhash maps, codegen-units = 4

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency code (vendored-crates), registered under `evm`. Static comparison only. No gate change.

## Result

One complete `.eh_frame` `.text` FDE, 910 bytes, 838 raw-equal, is a relocation-qualified match of one compiled body
of unmodified published crates: every byte outside the 4-byte relocation fields is equal (`offline.log`).

| #115 FDE | Bytes | Raw-equal | Relocation fields | Function |
| --- | ---: | ---: | ---: | --- |
| 0x43234e0 | 910 | 838 | 18 | revm-context 41.0.0 `JournalInner::create_account_checkpoint` |

Its callers are revm journal code at 0x4320ed0 and 0x43271f0 (not registered); the window takes component `evm` like the other revm-context journal packets.

The relocation fields are not compared. The fields are calls to the hashbrown `get_mut` of the state map, `JournalInner::checkpoint_revert` and `JournalInner::eip7708_transfer_log`, GOT calls to `Arc::drop_slow`, `RawVec::grow_one`, `Option::unwrap_failed` and the add-overflow panic, two constant-pool loads, three rodata locations and `_Unwind_Resume`. `census.py` checks that each relocation symbol resolves to one #115
value inside the window (for type 23, the field minus the addend). These values are read from #115, not linked by us.

## Harness

`harness/` is the harness of [RE-002-i11389-revm-foldhash-journal](../RE-002-i11389-revm-foldhash-journal/)
(revm 41.0.0 with three `optional_*` features, alloy-primitives 1.6.1 + `rand`, ruint 1.18.0, ThinLTO, rustc 1.95.0,
jemalloc, a `CacheDB<EmptyDB>` context), unchanged except for one line added to `harness/Cargo.toml`:
`codegen-units = 4`. Its `Cargo.lock` is that packet's lock.

## Controls

- The same harness with `codegen-units = 2` (the build of the sibling packet
  [RE-002-i11389-p06-revm-journal-new](../RE-002-i11389-p06-revm-journal-new/)) has no body of this length: the closest
  `JournalInner::create_account_checkpoint` is 881 bytes (`census.py --survey` in `offline.log`). The default-unit build of the
  foldhash-journal harness did not give this length either (scratch scan, not part of this log).
- Two independent builds give the same body; `--rebuild` finds it in a build.
- `tests/test_dep_revm_account_checkpoint_p06_115.py`: a one-bit change of the body and a one-byte shift of the window are refused,
  and a moved extent fails `check`.

## Observations, inferences, unknowns

- Observed: the extent is a complete FDE and the bytes outside the 18 relocation fields are equal.
- Inferred: as in the foldhash-journal packet, node #115 resolves alloy-primitives 1.6.x (or later) for revm.
  The unit count only selects which functions LLVM inlines; it is not a claim about the node build settings.
- Unknown: the node database and context types; the harness types are stand-ins, and equal bytes show an equal layout
  and inlining, not the same Rust type. Unwind records are not compared.

## Reproduce (repository root, Linux x86-64, rustc 1.95.0, offline crates.io cache)

```sh
P=research/work-items/RE-002-i11389-p06-revm-account-checkpoint
D=x86_64-unknown-linux-gnu/release/deps
sh $P/build.sh $TMPDIR/a; sh $P/build.sh $TMPDIR/b
python3 -B $P/census.py --generate $TMPDIR/a/$D $TMPDIR/b/$D
python3 -B $P/census.py
python3 tools/run_tests.py --only tests/test_dep_revm_account_checkpoint_p06_115.py
```
