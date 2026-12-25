# RE-001 node #115: the [T; 2] Debug formatter at 0x4234460, rust-core part 6, from a rayon stand-in harness (#11390)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; neither the node nor the harness binary is executed.

## Result

One new window: 0x4234460 (167 bytes, 151 raw-equal) equals `<[W32; 2] as Debug>::fmt` of `harness/` (rustc 1.95.0,
rayon 1.10.0, rayon-core 1.12.1, vendored jemalloc, 16 codegen units, thin LTO) outside the recorded relocation fields,
with the operand checks of `RE-010-alt-trading-state-json-decoders/census.py`. Two builds give equal objects (offline.log).
It writes `[`, two `DebugList` entries 32 bytes apart and `]`; `W32` is a 32-byte stand-in (the element type is not
identified). Tagged `foundation` / `rust-core`.

## Already registered by other packets

The same build also reproduces four functions that other packets registered while this one was in review, so they are
not registered here (offline.log):

| #115 function | Bytes | What this harness shows | Registered by |
|---|---:|---|---|
| 0x36cdc50, 0x36d3150, 0x3cedba0 | 193 each | `drop_in_place::<StackJob<SpinLatch, join_context::call_b<Option<I2>, _>, Option<I2>>>` with `enum I2 { A(String), B(String) }` | RE-001-i3929-nested-box-selector |
| 0x3cf39d0 | 206 | `drop_in_place::<Option<Vec<E>>>` of 0x160-byte rows, row drop at +0x10 (0x3d85960, labelled `TransactionSigned` drop) | RE-001-i3929-offset-sixteen-loop |

Observation for those entries: the three 193-byte functions are rayon job drops called from the fee-scale search join
code (0x36cdc50 from 0x35cac10, 0x36d3150 from 0x35c4920, 0x35c4eb0 and 0x35c6260, 0x3cedba0 from 0x3b88a60). Tag 3
of the result word is `JobResult::None`, tag 5 `Panic(Box<dyn Any + Send>)`, tags 0 to 2 the `Ok` value, of which only
tag 2 owns nothing; an `Option` around a two-variant string enum gives that test (`cmp eax, 2; je`).

## Reproduction

```sh
bash research/work-items/RE-001-node115-rust-core-p06-rayon-standins/build.sh OUT
python3 research/work-items/RE-001-node115-rust-core-p06-rayon-standins/census.py --verify --rebuild OUT/release/deps
python3 tools/run_tests.py --only tests/test_rust_core_p06_rayon_standins_115.py
```

build.sh needs rayon 1.10.0, rayon-core 1.12.1 and their dependencies in the local cargo cache (it builds offline).
