# RE-002 #11389 · revm-context 41.0.0 `JournalInner::new` (0x5463f90) with foldhash maps, codegen-units = 2

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency code (vendored-crates), registered under `assets`. Static comparison only. No gate change.

## Result

One complete `.eh_frame` `.text` FDE, 1165 bytes, 1024 raw-equal, is a relocation-qualified match of one compiled body
of unmodified published crates: every byte outside the 4-byte relocation fields is equal (`offline.log`).

| #115 FDE | Bytes | Raw-equal | Relocation fields | Function |
| --- | ---: | ---: | ---: | --- |
| 0x5463f90 | 1165 | 1024 | 36 | revm-context 41.0.0 `JournalInner::new` |

Its one caller is `Context::with_db` at 0x4f00a90 (registered by RE-002-node115-revm-borrow-probe-scan under `assets`, owner rule callers-first-party), so this window takes the same component.

The relocation fields are not compared. Eight of the fields are `R_X86_64_TPOFF32` (type 23) fields of the foldhash per-hasher thread-local seed (one local-exec `%fs:` offset each, no instruction rewrite); the GOT fields name foldhash `GLOBAL_SEED_STORAGE` and `GlobalSeed::init_slow`, `_rjem_malloc`, the core panic helpers and `RawVec::handle_error`; the PC-relative calls are the cleanup drops of `BitVec`, three hashbrown `RawTable` and `Vec<alloy_primitives::log::Log>`, and `_Unwind_Resume`. `census.py` checks that each relocation symbol resolves to one #115
value inside the window (for type 23, the field minus the addend). These values are read from #115, not linked by us.

## Harness

`harness/` is the harness of [RE-002-i11389-revm-foldhash-journal](../RE-002-i11389-revm-foldhash-journal/)
(revm 41.0.0 with three `optional_*` features, alloy-primitives 1.6.1 + `rand`, ruint 1.18.0, ThinLTO, rustc 1.95.0,
jemalloc, a `CacheDB<EmptyDB>` context), unchanged except for one line added to `harness/Cargo.toml`:
`codegen-units = 2`. Its `Cargo.lock` is that packet's lock.

## Controls

- The same harness with `codegen-units = 4` (the build of the sibling packet
  [RE-002-i11389-p06-revm-account-checkpoint](../RE-002-i11389-p06-revm-account-checkpoint/)) has no body of this length: the closest
  `JournalInner::new` is 860 bytes (`census.py --survey` in `offline.log`). The default-unit build of the
  foldhash-journal harness did not give this length either (scratch scan, not part of this log).
- Two independent builds give the same body; `--rebuild` finds it in a build.
- `tests/test_dep_revm_journal_new_p06_115.py`: a one-bit change of the body and a one-byte shift of the window are refused,
  and a moved extent fails `check`.

## Observations, inferences, unknowns

- Observed: the extent is a complete FDE and the bytes outside the 36 relocation fields are equal.
- Inferred: as in the foldhash-journal packet, node #115 resolves alloy-primitives 1.6.x (or later) for revm.
  The unit count only selects which functions LLVM inlines; it is not a claim about the node build settings.
- Unknown: the node database and context types; the harness types are stand-ins, and equal bytes show an equal layout
  and inlining, not the same Rust type. Unwind records are not compared.

## Reproduce (repository root, Linux x86-64, rustc 1.95.0, offline crates.io cache)

```sh
P=research/work-items/RE-002-i11389-p06-revm-journal-new
D=x86_64-unknown-linux-gnu/release/deps
sh $P/build.sh $TMPDIR/a; sh $P/build.sh $TMPDIR/b
python3 -B $P/census.py --generate $TMPDIR/a/$D $TMPDIR/b/$D
python3 -B $P/census.py
python3 tools/run_tests.py --only tests/test_dep_revm_journal_new_p06_115.py
```
