# RE-002 part vendored-crates-13: futures-util Map poll in the hyper 0.14.16 client

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only; never executed.
- Issue: #11389 (part vendored-crates-p13).
- Result: 1 complete FDE that had no window (477 bytes, 417 raw-equal, 1 compiled shapes), relocation-qualified, owner `futures_util` (dependency `vendored-crates`).

## What the window is

`0x2b77710` (477 bytes) is `<futures_util::future::future::map::Map<Fut, F> as Future>::poll` for the
connection future of a hyper 0.14.16 `Client<HttpsConnector<HttpConnector>, Body>`.

Observations (offline.log):
- The harness (`harness/`) is a small client and server program: hyper 0.14.16 client with hyper-tls 0.5.0,
  axum 0.6.20 server on hyper 0.14.29, tokio 1.53.1, jemalloc. hyper 0.14.16 and hyper-tls 0.5.0 are unmodified
  crates.io sources used as path copies (`census.py --build` fetches and copies them), so they can sit beside
  hyper 0.14.29. The lockfile pins futures-util 0.3.31; the node path `z_vendor/futures-util` carries no version.
- Two independent builds select the same body from the codegen-units 16 build. All bytes outside the 15
  relocation fields are equal (417 raw-equal), and both panic locations equal the node ones
  (`futures-util/src/future/future/map.rs:58` and `:62`).
- In the harness object the call fields name: the inner `Map::poll`; `drop_in_place` of
  `hyper::client::client::Client<HttpsConnector<HttpConnector>>`, of `Result<Pooled<PoolClient<Body>>, hyper::Error>`,
  of a `TryFlatten<MapOk<...>>` and three times of `Pooled<PoolClient<Body>>`; `core::panicking::panic`,
  `panic_in_cleanup` and `_Unwind_Resume`. In #115 the corresponding calls go to `0x2b72cc0`, `0x2aa6090`,
  `0x2aa47e0`, `0x2a98950` and `0x2a9a390`; the first three carry registry labels of the same kind.

Not checked: the relocation destinations are masked, not resolved; the callee correspondence above is by
registry label and call order only.

The census only keeps extents listed in `packet.json` (`only`). The same builds also reproduce several
uncompared FDEs that are allocated to other parts; they are left to those parts.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-hyper-client-map/census.py
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-hyper-client-map/census.py --build OUT
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-hyper-client-map/census.py --write OUT1 OUT2
python3 tools/run_tests.py --only tests/test_part_vendored_crates_13_hyper_client_map_115.py
```

The first command verifies the stored record against the capture. `--build` needs network access to crates.io
(cargo fetch) and an empty OUT directory.
