# RE-002 #11389 · revm-context 41.0.0 `JournalInner::tstore` (0x4324490) with foldhash maps

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency code (vendored-crates), registered under `evm` like the other revm packets. Static comparison only.
No gate change.

## Result

One complete `.eh_frame` `.text` FDE, 948 bytes, 904 raw-equal, is a relocation-qualified match of one compiled body
of unmodified published crates: every byte outside the 4-byte relocation fields is equal (`offline.log`).

| #115 FDE | Bytes | Raw-equal | Relocation fields | Function |
| --- | ---: | ---: | ---: | --- |
| 0x4324490 | 948 | 904 | 11 | revm-context 41.0.0 `JournalInner::tstore` |

Its one caller is `instructions::host::tstore` at 0x4331640 (registered by RE-002-i11389-revm-ruint120). The relocation
fields are not compared. Two of them are `R_X86_64_TPOFF32` (type 23) fields for the foldhash thread-local
`PER_HASHER_NONDETERMINISM`, a local-exec `%fs:` offset with no instruction rewrite. Two GOT fields name the foldhash
`GLOBAL_SEED_STORAGE` and `GlobalSeed::init_slow`. The rest are calls to the hashbrown `rustc_entry`, `get_mut`,
`remove` and `insert` of the transient-storage map, `RawVec::grow_one` and one rodata constant. `census.py` checks that
each relocation symbol resolves to one #115 value inside the window: for type 23 that value is the field minus the
addend, the thread-pointer offset. These values are read from #115, not linked by us.

## Harness

`harness/` is the borrowed-database probe of
[RE-002-node115-revm-borrow-probe-scan](../RE-002-node115-revm-borrow-probe-scan/) (revm 41.0.0, ruint 1.18.0, ThinLTO,
default codegen units, rustc 1.95.0) with one line changed in `harness/lib_ra/Cargo.toml`: alloy-primitives `=1.6.1`
with the `rand` feature instead of `=1.5.2`. `cargo update -p alloy-primitives --precise 1.6.1 --offline` also moved
sha3 and its keccak/digest dependencies; the committed `harness/Cargo.lock` is the exact graph. The same change made the
journal functions of [RE-002-i11389-revm-foldhash-journal](../RE-002-i11389-revm-foldhash-journal/) match: from 1.6
alloy-primitives hashes `AddressMap`/`FbMap` keys with `foldhash::fast` instead of `FxHasher`.

## Controls

- The unchanged probe harness (alloy-primitives 1.5.2, its own lock) has no body of this length: the closest
  `JournalInner::tstore` is 1000 bytes (`census.py --survey`, `offline.log`).
- The harness of RE-002-i11389-revm-foldhash-journal (same alloy change, `CacheDB<EmptyDB>` context) and the
  RE-002-i11389-revm-rand harness at 3 units give 1087 and 1562 bytes: scratch builds, not part of this log.
- Two independent builds give the same body; `--rebuild` finds it in a build.
- `tests/test_dep_revm_tstore_p06_115.py`: a one-bit change of the body and a one-byte shift of the window are
  refused, and a moved extent fails `check`.

## Observations, inferences, unknowns

- Observed: the extent is a complete FDE; the bytes outside the 11 relocation fields are equal; the type 23 fields and
  GOT fields name foldhash seed symbols in our build, consistent with a node map that hashes with foldhash.
- Inferred: node #115 resolves alloy-primitives 1.6.x (or later) for revm, as the foldhash-journal packet inferred.
- Unknown: the node database and context types. The probe types are stand-ins; equal bytes show an equal layout and
  inlining, not the same Rust type. The other `JournalInner::tstore` copy 0x5464420 (919 bytes, called from
  `host::tstore` at 0x4f04dd0) is not reproduced: no build here gives that length. Unwind records are not compared.

## Reproduce (repository root, Linux x86-64, rustc 1.95.0, offline crates.io cache)

```sh
P=research/work-items/RE-002-i11389-p06-revm-tstore
D=x86_64-unknown-linux-gnu/release/deps
sh $P/build.sh $TMPDIR/tsA; sh $P/build.sh $TMPDIR/tsB
python3 -B $P/census.py --generate $TMPDIR/tsA/$D $TMPDIR/tsB/$D
python3 -B $P/census.py
python3 tools/run_tests.py --only tests/test_dep_revm_tstore_p06_115.py
```

`census.py` with no option recomputes every number from `bodies.bin`, `records.json` and the target.
