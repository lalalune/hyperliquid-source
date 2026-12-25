RE-002-i11390-p01-hyper-conn-task-drop: hyper 0.14 client connection-task drop at 0x2abe9d0 (partial)
=====================================================================================================

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only; never executed.
- Issue: #11390 (part rust-core-p01). Owner: upstream drop glue (futures-util 0.3.31 / hyper 0.14 types), so the window is
  `dependency: vendored-crates`, component `foundation`, not first-party credit.
- Result: one complete FDE, `0x2abe9d0` (10 bytes), relocation-qualified: the 6 bytes outside its one relocation field
  equal a compiled body. **Partial**: the field's callee resolves as `differs` (see below).

## Observations (offline.log)

- Node bytes: `cmp dword [rdi],2; jbe 0x2aa35a0; ret`. No direct call or jump in `.text` reaches 0x2abe9d0. The only
  reference is one `R_X86_64_RELATIVE` entry for `0x64491a0`, the drop slot of a vtable with size 504, align 8 and
  first method `0x2b73060`.
- `0x2b73060` is registered (`node115-vc13-hconnmap-2b73060`, futures-util `Map::poll` of the outer Map around the hyper
  client connection future), and the tail-call target `0x2aa35a0` is registered (`node115-hhinst-2aa35a0`,
  `drop_in_place<hyper::client::conn::ProtoClient<MaybeHttpsStream<TcpStream>, Body>>`).
- [build.sh](build.sh) rebuilds the harness of RE-002-node115-part-vendored-crates-13-hyper-conn-map unchanged (codegen-units 16).
  Its 10-byte `drop_in_place<futures_util::future::future::Map<futures_util::future::try_future::MapErr<hyper::client::conn::Connection<MaybeHttpsStream<TcpStream>, Body>, Client::connect_to closure>, closure>>`
  equals the node body outside the one PLT32 field, whose symbol is the ProtoClient drop.
- [pack.py](pack.py) resolves that field with relmatch: callee `differs` (node 584 bytes, this build 805 bytes). The node
  ProtoClient drop was matched by the `fork-tls` build of RE-002-node115-hyper-h2-instances; in that build the Map drop
  inlines the ProtoClient drop (0x322 bytes), so it has no 10-byte body (negative result in offline.log).

## Inferences, not proved

- The node future is hyper's spawned client connection task (`conn.map_err(..)` mapped once more, boxed as
  `Pin<Box<dyn Future<Output = ()> + Send>>` by hyper's executor). The closures are hyper's; the type name comes from the
  harness build and the 504-byte size comes from the node vtable, not from the build.

## Reproduction

```sh
bash research/work-items/RE-002-i11390-p01-hyper-conn-task-drop/build.sh OUT     (needs crates.io for cargo fetch)
python3 -B research/work-items/RE-002-i11390-p01-hyper-conn-task-drop/pack.py OUT  (rewrites bodies.bin, windows.json, shard, pins)
python3 tools/run_tests.py --only tests/test_node115_p01_hyper_conn_task_drop.py
```
