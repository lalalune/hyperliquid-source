# RE-002 · rayon join_context closures of three parallel for_each bridges (3 windows)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis of the target and of compiled code only. No captured executable ran.

Dependency code (rayon-core 1.12.1 with rayon 1.10.0 and crossbeam-deque 0.8.5), component `foundation`, dependency `vendored-crates`. Not first-party credit. Found on the abci-p01 part list (#3923) by address proximity only; the part list called them root visitors.

## Observations

- 0x2953060, 0x29548f0 and 0x2958e40 (1250 B each) are the closure inside `rayon_core::join::join_context`: they push job B on the crossbeam deque, wake sleepers, call the bridge helper for half A, then pop or steal until job B is done and run it inline. Their panic locations are rayon-core and crossbeam-deque lines (checked below).
- Each has three direct callers: its bridge helper (0x29fa7c0, 0x29f89a0, 0x29f9b70) with `injected = false` (`xor edx, edx`), and two `StackJob::execute` bodies (cold and cross paths). The helper 0x29fa7c0 is called from the orderbook function 0x23d76c0 and folds a slice of 24-byte elements, calling one closure with pointers to the words at +8 and +16.
- The closure keeps `injected` as a live argument and inlines `StackJob::run_inline` for job B. None of the 29 join_context closure windows in deps-rayon-bridge-jobs.json keeps `injected` in a stack slot (`live_injected.py`, output in the log); those have it constant-folded.
- The result type is `()` (JobResult tag word 0/1/2 with no payload); producer and consumer are two words each, the consumer passed on the stack.

## Source

`src/main.rs` runs one `par_iter().map(|b| (&b.key, &b.value)).for_each(..)` over a slice of 24-byte stand-in buckets. The types are stand-ins with the same sizes; they do not name the orderbook types of the node. `build.sh` builds it with rustc 1.95.0, ThinLTO, opt-level 3, overflow checks, codegen-units 2 and prefixed jemalloc, from crates vendored in this repository. `census.py` is the census of RE-002-node115-rayon-bridge-jobs with this packet unit count, prefix and shard, plus a `require` wrapper for the stricter `byte_progress.require`.

## Result

[offline.log](offline.log): two clean builds give the same census. One compiled closure body equals all three target FDEs outside 4-byte relocation fields:

| Start | Bytes | Raw-equal bytes |
|---|---:|---:|
| 0x2953060 | 1250 | 1119 |
| 0x29548f0 | 1250 | 1118 |
| 0x2958e40 | 1250 | 1118 |

18 panic locations (crate, file, line, column) and 3 other data fields agree; 18 of 72 call fields reach functions equal to the ones this build calls; 12 callees without type parameters lead to one address each. The other call destinations (the three helpers, the job vtables) are recorded, not proved. The three node windows reuse one compiled body: their bytes agree outside relocations, but the helpers they call differ.

Registered: 3 new windows, 3,750 B, in research/byte-windows/abci-p01-rayon-joins.json (ids `node115-abci-rayon-joins-*`).

## Codegen units

Only codegen-units 2 or 4 give this shape for this probe; 8 and more give the constant-folded closure (see the scratch sweep in the log). The unit count is a build device for the probe, not a claim about the unit count of the node.

## Not shown

- The producer, consumer and per-item closure types of the node (orderbook code at 0x23d76c0, book/mod.rs:1153) are not identified.
- The sibling closures with a `LinkedList<Vec<T>>` result (0x2951590 and 0x2955920, 1618 B, T = 20 B; 0x2952960, 1790 B, and 0x2952250, 1806 B, T = 48 B owning a list) come from `Vec::into_par_iter()`: their StackJob drop empties a DrainProducer slice. A probe with `into_par_iter().filter_map(..).collect()` reaches 1586 B with the live `injected`; the cleanup tails still differ. Not registered.

## Replay

    p=research/work-items/RE-002-node115-abci-rayon-joins
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/census.py"
    python3 tools/run_tests.py --only tests/test_abci_rayon_joins_115.py
    bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
    python3 "$p/census.py" --write work/a work/b
