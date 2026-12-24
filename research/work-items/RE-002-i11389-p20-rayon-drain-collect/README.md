# RE-002 #11389 · rayon drain-collect StackJob::execute in node #115 (part p20)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency `vendored-crates` (rayon-core 1.12.1 with rayon 1.10.0), component Foundation.

## Result

Three functions of the same shape match a compiled body of
`<rayon_core::job::StackJob<SpinLatch, F, CollectResult<A>> as Job>::execute`
outside four-byte relocation fields:

| Start | Bytes | Raw-equal |
|---|---:|---:|
| 0x5663700 | 836 | 780 |
| 0x56670d0 | 836 | 780 |
| 0x566c6c0 | 836 | 780 |

Nothing is newly registered by this packet. The three extents were registered
from a compiled build by `RE-002-node115-p04-rayon-jobs` (ids `node115-p04rj-*`)
before this packet landed, so they are listed in `withdrawn.json` and this
packet is kept as an independent second comparison (same 780 raw-equal bytes
each). One compiled body covers all three copies; their callees (the bridge
helper each one calls) are recorded in `census.json`, not proved to be the
same instance.

## What the build is

`src/main.rs`: `Vec<[u64; 2]>::into_par_iter().map(..).collect::<Vec<A>>()`, where
`A` (0x88 bytes) holds a `Vec<B>` at +0x18 and `B` (0x90 bytes) holds a `String`
at +0x20. These are layout stand-ins decoded from the node drop loop of the
`JobResult::Ok(CollectResult<A>)` (element stride 0x88, inner stride 0x90, inner
buffer freed with size `cap * 0x90`). They fix the layout, not the node types
that started the job.

Observed requirements (see `offline.log`):
- The producer must be `vec::DrainProducer` (`into_par_iter` on a `Vec`).
  A slice `par_iter` gives 837 bytes with the producer loaded before the length
  check.
- Codegen units 4. Units 1, 2, 8, 32, 64 give 834-839 bytes or a different
  register assignment in the drop loop.

## Not reproduced

The 467-byte functions 0x54453b0, 0x5445f60, 0x5446490 (same element types,
`run_inline` side) do not come out of this build.

## Replay

Linux x86-64, Python 3.12, rustc and cargo 1.95.0, offline. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-i11389-p20-rayon-drain-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 tools/run_tests.py --only tests/test_p20_rayon_drain_collect_115.py
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

`census.py` and `build.sh` are copies of the tools of the RE-002-node115-rayon-bridge-jobs
packet with the prefix, shard and unit count changed; the
crossbeam-deque 0.8.5 sources are taken from the `vendor/` folder of that packet.
