# Rayon join jobs of the risk deficit collection (6 functions, #11389)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only.

## Result

| Window | Bytes | Equal outside relocation fields | Raw-equal | Bridge helper |
| --- | ---: | ---: | ---: | --- |
| `0x35cd710` `join_context` closure | 1,282 | 1,170 / 1,170 | 1,177 | 0x3ec0260 |
| `0x35cf010` `join_context` closure | 1,282 | 1,170 / 1,170 | 1,178 | 0x3ec0cf0 |
| `0x35c5890` `StackJob::run_inline` | 398 | 350 / 350 | 353 | 0x3ec0260 |
| `0x35c6a20` `StackJob::run_inline` | 398 | 350 / 350 | 352 | 0x3ec0cf0 |
| `0x37217c0` `StackJob::execute` | 747 | 675 / 675 | 676 | 0x3ec0260 |
| `0x3718f70` `StackJob::execute` | 747 | 675 / 675 | 676 | 0x3ec0cf0 |

6 new windows, 4,854 bytes, each equal to a compiled function outside its relocation fields. For each of the three
compiled bodies the census over every node FDE of that size returns exactly its two copies, and every relocation of
every copy binds to one node destination (`records.json`, `bindings`). Each copy reaches its own bridge helper
(table), and each `join_context` closure calls the `run_inline` of the same helper.

## Observations

- The compiled functions come unchanged from the committed probe of
  [RE-007-i3912-risk-deficit-bridge](../RE-007-i3912-risk-deficit-bridge/README.md), which registered the two
  946-byte bridge helpers 0x3ec0260 and 0x3ec0cf0. This packet adds no Rust source; `check.py` builds that probe and
  picks the functions by symbol hash.
- `execute` reads the thread-local `LOCAL_PANIC_COUNT` through two `R_X86_64_TPOFF32` fields (addends 0 and 8). The
  shared comparison harness resolves every field as PC-relative, which gives two different destinations for one
  symbol. `check.py` binds a TPOFF32 field to the offset stored in the node minus the field addend instead: both
  sites of both copies then name the same thread-local variable.
- The census of the `join_context` symbol also lists 0x3b8b3f0 and 0x3b8cb50 for another compiled function of the
  same hash token; both are registered by another packet (`node115-i3929-dw3-*`) and are not claimed here.

## Inference and limits

- Rayon generics instantiated for the risk deficit collection: registered under `risk` with
  `dependency: vendored-crates`, as the helper windows. Not first-party credit.
- The labels name the row as a 48-byte value without drop glue (`run_inline` frees each `Vec` with stride 0x30 and
  drops no element); the row fields come from the probe and are not proven by these bodies.

## Reproduce

```sh
P=research/work-items/RE-007-p15-deficit-bridge-jobs
(cd $P && sha256sum -c MANIFEST.sha256)
python3 -B $P/check.py --out "$TMPDIR/dbj"
python3 -B -m unittest tests/test_p15_deficit_bridge_jobs_115.py
```

`check.py` rebuilds and checks `bodies.bin` and `records.json`; `--write` rewrites them, registers the windows in
`research/byte-windows/deps-deficit-bridge-jobs-p15.json` and pins the evidence digests. Needs `cargo +1.95.0` with
the vendored dependencies. No captured binary is executed.
