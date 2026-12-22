# RE-002 · #3912 · rayon `collect_with_consumer` instances in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses,
exclusive ends. The captured node was only read, never executed.

Dependency code (rayon 1.10.0), registered under component `foundation` with dependency
`vendored-crates` like the windows of
[RE-002-node115-rayon-bridge-jobs](../RE-002-node115-rayon-bridge-jobs/README.md). Not first-party
credit. The part list of action-wire-p04 allocated these functions to action-wire by address only.

## Result

Three complete `.eh_frame` functions equal a compiled `rayon::iter::collect::collect_with_consumer`
outside their four-byte relocation fields (`census.json`):

| #115 extent | Bytes | Raw-equal | Fields | Element type in #115 (observed) | Stand-in |
|---|---:|---:|---:|---|---|
| 0x4301b30..0x4301ce0 | 432 | 369 | 16 | 40 B, BTreeMap at +0x10, map closure of 3 words | `Mapped`, `threes` |
| 0x4301ce0..0x4301e82 | 418 | 355 | 16 | 112 B, align 16, out-of-line `CollectResult` drop | `Res`, `ones` |
| 0x4301e90..0x4302054 | 452 | 385 | 17 | 24 B `Vec` of 112 B elements with tag 0x1a2 checks | `Vec<Res>`, `ones` |

Total 1,302 bytes, 1,109 raw-equal, 3 distinct bodies. 11 of 34 call fields lead to the function
this build calls (census rule); the rest are recorded, not proved. 9 panic locations (rayon
`collect/mod.rs` assertion, `raw_vec` capacity) and 15 data fields are checked by content.

## Observations

- Each body reserves `len` elements (`do_reserve_and_handle` 0x43bd910 with the element size and
  alignment), inlines `rayon_core::current_num_threads` (TLS getter 0x5bbd780, worker registry at
  +0x110, global registry fallback, `num_threads` at +0x208), calls one `bridge_producer_consumer`
  helper (0x3ec1350, 0x3ebdd10, 0x3ec1b80) and panics with `expected {} total writes, but got {}`.
- 0x4301b30 and 0x4301ce0 drop the `CollectResult` through a pointer in the unwind path
  (0x37bd940, 0x37bd9c0) and keep a `panic_in_cleanup` pad. 0x4301e90 also calls the out-of-line
  drop 0x37bda40 on the success path (`release_ownership`).
- No direct callers: the three are reached from other code through calls this packet did not trace.

## Method and limits

`src/` is the RE-002 rayon bridge harness plus `threes`, `ones`, `more`, `most` in `iters.rs` and
the `Res` stand-in in `rows.rs`. Type arguments are layout-equivalent stand-ins, not the node types.
`census.py` is the RE-002 census with its own prefix and shard, `UNITS = (10,)`, and two `require`
conditions wrapped in `bool()` for the stricter `tools/byte_progress.require`. `build.sh` builds
once at 10 codegen units (ThinLTO, opt-level 3, overflow checks).

The unit count matters (scratch observations, not logged here): at 8, 9 and 16 or more units
`current_num_threads` stays out of line or the `CollectResult` drop is argument-promoted into the
caller's unit, and none of the three bodies equal the target.

## Reproduce

```sh
p=research/work-items/RE-002-i3912-rayon-collect
bash $p/build.sh work/rc-a && bash $p/build.sh work/rc-b
python3 -B $p/census.py --write work/rc-a work/rc-b
python3 -B $p/census.py
python3 tools/run_tests.py --only tests/test_rayon_collect_115.py
```

`offline.log` holds these commands and their outputs.
