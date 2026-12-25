# RE-002 part vendored-crates-13: futures-util Map::poll around the hyper client connection (0x2b73060)

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only; never executed.
- Issue: #11389 (part vendored-crates-p13).
- Result: 1 complete FDE that had no window, `0x2b73060` (137 bytes, 103 raw-equal, 9 relocation fields masked),
  relocation-qualified, dependency `vendored-crates` (futures-util 0.3.31 generic code, not first-party credit).

## What the window is

`<futures_util::future::future::map::Map<Fut, F> as Future>::poll` for an outer `Map` whose inner future is
another `Map` over the hyper 0.14 client connection: poll the inner future, on `Ready` take the closure
(state word set to 5 = Complete), drop the `ProtoClient<MaybeHttpsStream<TcpStream>, Body>` it held, and panic with
the futures-util messages on a poll after completion.

Observations (offline.log):
- Two builds at codegen-units 16 (tm-8, tm-9, the builds of the
  [tokio-archive-stage](../RE-002-node115-part-vendored-crates-13-tokio-archive-stage/README.md) packet; the harness
  here is a byte-identical copy, see the `diff -r` in the log) select the same body. Every byte outside the 9
  relocation fields equals node #115.
- The panic locations decoded from the node at this FDE are `z_vendor/futures-util/src/future/future/map.rs:58`
  and `:62`, so the node function is futures-util `Map::poll`.
- The harness function calls an inner `Map::poll` and `drop_in_place::<hyper::client::conn::ProtoClient<MaybeHttpsStream<TcpStream>, Body>>`.
  In the node the corresponding calls go to 0x2b73c20 and 0x2aa35a0; 0x2aa35a0 starts with a test of tag 2
  at offset 0, consistent with the `ProtoClient::H2` variant check.

Inferences, not proved:
- The future is hyper 0.14 `Client::connect_to`'s connection task, `conn.map_err(..).map(..)`-style; the exact closures
  are not identified. The labels of the two callees are not compared here.
- The node inner `Map::poll` (0x2b73c20) is 10,509 bytes, the harness one 975 bytes: the node inlines the whole
  connection poll there. That does not change this outer function.

Not done: relocation destinations are masked, not resolved; 0x2b73c20 and 0x2aa35a0 have no window from this packet.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-hyper-conn-map/census.py
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-hyper-conn-map/census.py --build OUT
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-hyper-conn-map/census.py --write OUT1 OUT2
python3 tools/run_tests.py --only tests/test_part_vendored_crates_13_hyper_conn_map_115.py
```

The first command verifies the stored records against the capture. `--build` needs network access to crates.io
(cargo fetch) and an empty OUT directory.
