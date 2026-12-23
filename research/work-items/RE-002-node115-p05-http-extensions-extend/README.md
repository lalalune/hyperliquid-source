# RE-002 · node115 p05: http 0.2.12 Extensions::extend

- Issue: #11390 (rust-core part p05). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only, never executed.
- Result: 1 complete FDE that had no window, `0x2e55800` (1,346 bytes, 1,294 equal before relocation), matches outside its
  15 relocation fields; the matcher resolves every field equal (callee body, data or import name). Numbers: [offline.log](offline.log).
- Owner: crates.io http 0.2.12, `http::extensions::Extensions::extend`. Dependency code (`vendored-crates`), no first-party
  credit, no gate change.

## Build

[harness](harness/) is one binary crate: http 0.2.12, tikv-jemallocator 0.6.0 as global allocator, release profile
`lto = "thin"`, `overflow-checks = true`, rustc 1.95.0 with `-C save-temps`. It calls `Extensions::extend` from one
`#[inline(never)]` function.

```sh
p=research/work-items/RE-002-node115-p05-http-extensions-extend
bash $p/build.sh $TMPDIR/hx
python3 $p/census.py record $TMPDIR/hx/objects
python3 $p/census.py verify
python3 $p/census.py self-test
python3 $p/census.py rebuild DIR
python3 $p/register.py
```

`verify` and `self-test` need no build. `rebuild` requires a second build to give the same body and resolutions.

## Observations

- The node function tests the incoming `Option<Box<AnyMap>>`, stores it when the receiver has none, and otherwise runs
  the inlined `HashMap::extend` (reserve of half the incoming length when the map is not empty, 32-byte buckets of
  `(TypeId, Box<dyn Any + Send + Sync>)`), then frees the incoming box. That is the http 0.2.12 source of `extend`.
- The same harness with `http = "=1.4.2"` in place of 0.2.12 gives no match (offline.log). The 1.x crate is not the owner.

## Unknowns

- The node callers of `0x2e55800` are not identified here (axum 0.6.20 / hyper 0.14 use http 0.2.12).
