# RE-009 issue 11389 (vendored-crates-p15): rayon JobResult<(CollectResult, CollectResult)> drop 0x36da950

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Upstream code: dependency-tagged (`component: foundation`, `dependency: vendored-crates`), no first-party credit.

## Result

The complete `.eh_frame` FDE 0x36da950..0x36dac78 (808 bytes) equals, in every byte outside the 80 relocation-field
bytes (728 of 728), the rustc 1.95.0 drop glue
`drop_in_place::<UnsafeCell<JobResult<(CollectResult<T>, CollectResult<T>)>>>` built from unmodified rayon 1.10.0 and
rayon-core 1.12.1 (732 bytes raw-equal). The relocation fields stay masked; none were filled from the target. Shard:
`research/byte-windows/dep-p15-rayon-jobresult-pair-drop.json`, id `node115-p15-rayon-pair-drop-36da950`.

## Harness and stand-ins

`rayon/` is a staticlib (ThinLTO, overflow checks, 4 codegen units, jemalloc) whose `batch` collects
`xs.par_iter().map(ext).collect::<Vec<Vec<Option<E>>>>()`, so rayon collect joins produce the pair result.
`E` is a layout stand-in for the node element: a 0x70-byte enum with a u16 tag and an out-of-line drop (`drop_e`;
the node calls 0x3d8d370 there, an 842-byte function that is not claimed here). `ext` and `release` are external
declarations. The node element type is not identified.

## Observations and unknowns

- Owner: `crate:rayon_core` (RE-001 owners table, rule callers-dependency).
- Only the 4-unit build emits the 808-byte body; 1, 2, 8 and 32 units give 311, 203, 342 and 203 bytes for this
  drop (earlier-run control in `offline.log`). The unit split is a build device, not a claim about the node build.
- Unknown: the real element type and its drop (0x3d8d370).

## Reproduce

```sh
cd research/work-items/RE-009-p15-rayon-jobresult-pair-drop
sha256sum -c MANIFEST.sha256
python3 -B compare.py
sh build.sh $TMPDIR/pd
python3 -B compare.py --build $TMPDIR/pd --write
cd ../../.. && python3 tools/run_tests.py --only tests/test_p15_rayon_jobresult_pair_drop_115.py
```

`offline.log` holds the commands and outputs behind every number above (two clean builds with the same bytes, the
overlap check, the codegen-unit control). Static reads and an offline build only; the node was not executed.
Harness and scripts are MIT; rayon keeps its MIT/Apache-2.0 license.
