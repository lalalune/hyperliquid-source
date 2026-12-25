# RE-009, issue 3923: rayon join_context closures of three one-word-consumer for_each bridges (3 windows)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis of
the target and of compiled code only. No captured executable ran.

Dependency code (rayon-core 1.12.1 with rayon 1.10.0 and crossbeam-deque 0.8.5), component `foundation`, dependency
`vendored-crates`. Not first-party credit. The three functions were on the abci-p02 part list of issue 3923 by address
proximity only, labelled "Root option, array or field visitor"; they are not serde visitors.

## Result

[offline.log](offline.log): two clean builds give the same census. One compiled closure body equals all three target
FDEs outside 4-byte relocation fields, 35 fields each:

| Start | Bytes | Raw-equal bytes |
|---|---:|---:|
| 0x2954de0 | 1219 | 1087 |
| 0x2955f80 | 1219 | 1087 |
| 0x29582e0 | 1219 | 1087 |

3 windows, 3,657 bytes, 3,261 raw-equal. 18 panic locations (crate, file, line, column) and 21 data fields agree; 18
of 72 call fields reach functions equal to the ones this build calls; 12 callees without type parameters lead to one
address each (census.py checks them against the capture). Registered in research/byte-windows/abci-p02-foreach-joins.json
with ids `node115-i3923-foreach-joins-*`.

## Observations

- Each function is the closure inside `rayon_core::join::join_context` for a `bridge_producer_consumer` helper: it
  pushes job B on the worker deque, wakes sleepers, calls the helper for half A, pops or steals until job B is done and
  runs it inline. It keeps `injected` as a live argument, stored at rsp+0xc, like the closures of
  RE-002-node115-abci-rayon-joins at 0x2953060, 0x29548f0 and 0x2958e40, 1250 B each.
- Unlike those, the consumer is one word: the helper of 0x2954de0, 0x29f8f40 (423 B, not compared here), takes the
  consumer on the stack as a single pointer and its sequential fold calls `<&F as FnMut>::call_mut` out of line at
  0x2425d20 once per 0x120-byte element: a `ForEachConsumer { op: &F }` over a slice producer, result `()`.
- 0x29f8f40 is called from the outer helper 0x29f89a0, whose fold walks 0x200-byte items and runs a fresh bridge over
  the Vec at item offset 0 with the same consumer word, i.e. a flat_map over an inner par_iter then for_each in node
  code. The outer helper and its closure are not part of this packet.
- Direct callers of 0x2954de0: its helper 0x29f8f40 with injected = false, and the cold and cross StackJob execute
  bodies 0x2a10840 and 0x2a162c0, already registered under foundation.

## Source

`src/main.rs` runs one par_iter().for_each(f) over a slice of 288-byte stand-in items, with inline(never) on the
closure f. The types are stand-ins with the same sizes; they do not name the node types. `build.sh` builds it with
rustc 1.95.0, ThinLTO, opt-level 3, overflow checks and codegen-units 2 from the vendored rayon sources in this
repository, the same crate setup as RE-002-node115-abci-rayon-joins. census.py is the census of that packet with the
prefix and shard of this one.

## Codegen units

Codegen-units 2 gives this shape; the same source at codegen-units 4 gives no qualifying window (offline.log), and a
scratch probe at 16 units inlined one helper level into the closure and kept StackJob::run_inline out of line, 1189 B,
not committed. The unit count is a build device for the probe, not a claim about the unit count of the node.

## Not shown

- The per-item closure 0x2425d20 and the producer and item types of the node are not identified.
- The other join closures on the same part list carry LinkedList of Vec results (JobResult drops 0x29e9070 and
  0x29e66a0) and are not compared here: 0x2957750 1272 B; 0x2956450 and 0x2959330 1521 B; 0x29552b0 and 0x29570e0
  1634 B; 0x2956a50, 0x2957c50 and 0x29587b0 1666 B.

## Replay

    p=research/work-items/RE-009-i3923-rayon-foreach-joins-115
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/census.py"
    python3 tools/run_tests.py --only tests/test_rayon_foreach_joins_115.py
    bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
    python3 "$p/census.py" --write work/a work/b
