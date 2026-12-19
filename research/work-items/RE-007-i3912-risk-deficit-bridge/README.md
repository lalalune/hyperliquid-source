# RE-007 · 3912: rayon bridge helpers of the risk deficit collection (0x3ec0260, 0x3ec0cf0)

Issue 3912 (found on the action-wire-p03 part list; the code belongs to `risk`). Target: Linux x86-64 node 115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was
not run.

## Result (from `offline.log`)

The probe in `probe/` (rustc 1.95.0, ThinLTO, jemalloc, overflow checks, vendored Rayon 1.10.0 / rayon-core 1.12.1,
indexmap 2.7.1) compiles one 946-byte `rayon::iter::plumbing::bridge_producer_consumer::helper`. The census over
every node 115 FDE of 946 bytes finds it at exactly the two addresses below. Both are equal outside the relocation
fields, and every relocation binds consistently (`records.json`, `bindings`).

| node 115 function | Bytes | Equal outside relocation fields | Raw-equal | Joins through | Reached from |
| --- | ---: | ---: | ---: | --- | --- |
| 0x3ec0260 | 946 | 886/886 | 890/946 | in_worker 0x3b923b0 | vec::IntoIter::with_producer 0x457dbb0 |
| 0x3ec0cf0 | 946 | 886/886 | 890/946 | in_worker 0x3b91670 | vec::IntoIter::with_producer 0x457d810 |

2 newly registered windows, 1,892 B, component `risk`, dependency `vendored-crates` (a rayon generic instantiated
for a risk closure), shard `research/byte-windows/risk-deficit-bridge-helper.json`. The relocation fields bind to
`IndexMap::get` 0x4716be0, `FlatMapIterFolder::consume` 0x442db80 (registered by RE-007-node115-risk-deficit-consume),
`LinkedList::push_back` 0x4545a30, the `LinkedList` drop 0x4591c30, the Rayon worker-thread TLS accessor 0x5bbd780,
`global_registry`, `in_worker` (one per helper), `_rjem_sdallocx`, `panic_fmt`, `panic_in_cleanup`,
`_Unwind_Resume` and the panic message and location data. The probe also builds an 810 B helper (the device
pipeline below); no node 115 FDE of that size has equal bytes, and it is not claimed.

## Observations (from the node 115 code)

- The two helpers are identical apart from the `in_worker` call (0x3b923b0 against 0x3b91670): the same pipeline
  instantiated twice. Their loops walk 8-byte items, look each up through `IndexMap::get` 0x4716be0, skip misses,
  and pass hits to 0x442db80, which calls `UserState::margin_deficits` (registered risk window 0x3beb390).
- `ListVecFolder::complete` is inlined into the helper: an empty check, `push_back` 0x4545a30 out of line, and the
  free of an empty vector of 48-byte elements.
- The callers 0x457dbb0 and 0x457d810 are Rayon `vec::IntoIter::with_producer` (registered vendored windows), so
  the users arrive as a `Vec` drained in parallel.

## Source and devices

`probe/main.rs` derives from `src/node115-risk-deficit-consume` (same lock, vendored patch table, margin modules
included by path): the map becomes an `IndexMap`, and `deficits` takes `Vec<&[u8; 20]>` with `into_par_iter`.
Two devices shape inlining. They are build devices, not claims about the node source:

- module `extra` (from the consume crate) keeps `margin_deficits` out of line;
- `deficits2`, a second pipeline (`IndexMap::par_iter().flat_map_iter(..).collect()`), shares
  `LinkedList<Vec<Deficit>>::push_back`, so push_back stays out of line and `complete` inlines, as in node 115.

Inference, not tested here: in node 115 the second user of push_back may be the second helper instance itself.
In a scratch build with two identical copies of `deficits`, rustc outlined `Folder::consume_iter` instead (not
reproduced in this packet). The key type, `Params` and the second call site remain unknown.

## Replay

```sh
python3 research/work-items/RE-007-i3912-risk-deficit-bridge/check.py --out "$(mktemp -d)"          (must reproduce)
python3 research/work-items/RE-007-i3912-risk-deficit-bridge/check.py --out "$(mktemp -d)" --write  (re-register)
python3 tools/run_tests.py --only tests/test_i3912_risk_deficit_bridge.py
```
