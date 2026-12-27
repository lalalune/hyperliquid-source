# RE-002 #11364: unwind record of `0x5b06790`

- Component: `staking` (part of #3928 and #11364). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: the writer of `c`, `m` and `e` at `0x5b06790` (316 B) came into the [staking list](../RE-001-node115-staking-binary-inventory/README.md) with its fifth version. Is its unwind record equal to the
  one of the compiled body?
- Result: [results.tsv](results.tsv). [build.py](build.py) makes the build of [RE-001-i3929-pretty-cme-row](../RE-001-i3929-pretty-cme-row/README.md) again (rustc 1.95.0, x86_64-unknown-linux-gnu, offline) and
  keeps the record of the function that equals the node outside its relocation fields ([compiled.jsonl](compiled.jsonl)). [verify.py](verify.py) compares it without a build.
- `equal` means the same CFI program, range, personality and exception table by the digest of `tools/unwind_registry.py`. No gate changes, and the byte window is not touched.

## Evidence

- Change types: non-ui
- Test results and proof: [offline.log](offline.log); records with one changed bit are refused.
- Runtime logs: [offline.log](offline.log). Static comparison only. No harness program and no node code was run.

```
python3 -B research/work-items/RE-002-i11364-unwind-sweep-staking-epoch-row/build.py
python3 -B research/work-items/RE-002-i11364-unwind-sweep-staking-epoch-row/verify.py
python3 tools/run_tests.py --only tests/test_unwind_sweep_staking_epoch_row_115.py
```
