# RE-001 #3906: 0x57d1dc0 and 0x57d2200 and 0x2c7e4d0 are instances of one generic FileModTimeTracker constructor; 0x57d1dc0 and 0x2c7e4d0 match

- Component ID: foundation (`base/src/file_mod_time_tracker.rs`, Location `file_mod_time_tracker.rs:119:17`; issue #3906).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: eb0c057503 (origin/main); round 5 rebased on 66a9542745. Static analysis and offline compilation only; the node is never executed.
- Claim status: the call graph, constants, Locations and store order below are observations re-derived by
  [verify.py](verify.py) ([static.log](static.log), 24 checks). That both functions compile from one generic source is an
  inference from the rebuild in [attempt.log](attempt.log). The value types are stand-ins. Round 5: `0x57d1dc0` is
  relocation-qualified (1,087 B, 962 raw-equal, 927 of 927 equal outside relocation fields, 3 literal operands equal) and
  registered as window `node115-i3906-tld-57d1dc0` in `research/byte-windows/transport-p01.json`. The same source,
  instantiated for `IpOverrides`, also matches `0x2c7e4d0` (1,276 B, 1,102 raw-equal, 1,100 of 1,100 outside relocation
  fields), registered as `node115-i3906-tld-2c7e4d0`. `0x57d2200` is still not byte-equal. No gate changes.
- Scope: `0x57d1dc0` (1,087 B, previously only an owner-table lead with no packet) and `0x57d2200` (980 B, modelled in
  [RE-001-node115-foundation-file-tracker-default](../RE-001-node115-foundation-file-tracker-default/README.md)).
  Excluded: the writers `0x50dd6e0`/`0x50df110`, the readers and the loader `0x57d25e0`, which are already registered.

## Question

Round 3 left one question open: is `0x57d2200` an instance of a generic `load_or_default<T>`? That packet rebuilt it as a
non-generic function and missed by 15 B and a 0x30-byte frame. What is `0x57d1dc0`, which carries the same Location?

## Observations

- `0x57d1dc0` has one caller, `0x5a72115` in `0x5a71ee0`, at Location `node/src/consensus/heartbeat_tracker.rs:59:39`
  (`0x64b8d08`), with the file name `heartbeat_jailing_config` (`0x64b89c0`) and `create = 1` (`0x5a720f6`). The
  [heartbeat config packet](../RE-001-node115-heartbeat-config/README.md) gives the value: a bool and an f64
  (`dry_run`, `latency_ema_jail_threshold`), read by `0x50dce20` and reloaded by `0x57d37c0`.
- Its body is the `0x57d2200` algorithm for a 16-byte value with the default `{0.15, true}`. It runs the regular-file test
  `0x1500d20`, then forces build mode on either create route, then writes through `0x50dd6e0` with `unwrap_failed` at the caller's
  Location. The load path clones the path, then calls the modification time through the GOT and the reader `0x50dce20` directly. On
  error it reports `could not load file, using default value. Error: {e}` (`0x43dc01`, Location `0x64b0c00`) and keeps the error.
  Both fallbacks use interval 5.0, an unprimed gate and the epoch stamp `0xf6401a`.
- The difference from `0x57d2200`: the loader is inlined (no call to `0x57d25e0`). The `0x57d2200` instance (72-byte
  value) calls `0x57d25e0`, which `0x5644c40` also calls directly (`0x56450c3`).
- Calls follow the generic-instance pattern. Non-generic helpers (regular-file test, modification time, report, `Once`)
  go through the GOT. Generic helpers instantiated with `T` (reader, writer) are called directly. The `Once` state is read
  directly.
- The error route stores in this order: path, interval, gate, mtime, value, error. The not-file route stores path, mtime,
  value, interval, gate, error.

## Implementation and comparison

- [harness/](harness/) and [base/](base/) copy the
  [RE-012 tracker harness](../RE-012-node115-file-mod-time-tracker/README.md). The tracker and reader are generic in `base`
  and instantiated downstream. The copy adds `FileModTimeTracker::<T>::load_or_default` and `load` in
  [base/src/file_mod_time_tracker.rs](base/src/file_mod_time_tracker.rs), plus a stand-in writer `write_to_file::<T>` and
  `Cadence::new`. In [harness/src/main.rs](harness/src/main.rs), callers instantiate it for the heartbeat value (create, default
  0.15/true) and for the gossip value (no create, default captures `&chain`). A second direct caller of `load` mirrors `0x5644c40`.
  The gossip stand-in uses three single-byte fields instead of `[bool; 4]`, because the node stores only three bytes.
  Cargo.lock is unchanged from RE-012.
- The field declaration order `path, modified, value, checks, error` keeps the RE-012 layout and gives the node's not-file
  store order. All 24 orders with `path` first were built ([orders.log](orders.log): name, symbol hash, length, differing lines). Others are 1,048 to 1,087 B with 12 to 27 differing lines.
- [compare.py](compare.py) builds with rustc 1.95.0 (ThinLTO, 16 units, offline, locked) and compares each target with its
  closest compiled instance. Two fresh builds give byte-identical reports.

| Target | Node | Rebuild | Differing normalized lines | Equal outside relocation fields |
| --- | ---: | ---: | ---: | --- |
| `0x57d1dc0` load_or_default (heartbeat) | 1,087 B | 1,087 B | 0 (round 4: 6, 3 instructions moved) | 927 of 927 B, raw 962, accepted (round 4: 872) |
| `0x2c7e4d0` load_or_default (IpOverrides, round 5) | 1,276 B | 1,276 B | 0 | 1,100 of 1,100 B, raw 1,102, accepted |
| `0x57d2200` load_or_default (gossip) | 980 B | 986 B | 109 (round 4: 115) | n/a (length differs) |
| `0x57d25e0` load (gossip) | 488 B | 533 B | 133 | n/a |
| control `0x57d37c0` reload_if_changed | 632 B | 632 B | 0 | 552 of 552, accepted |
| control `0x50dce20` read_from_file | 789 B | 789 B | 0 | 693 of 693, accepted |

- The two RE-012 controls are still accepted after the field reorder, so the harness change does not perturb registered code.
- `0x57d1dc0` residual in round 4 (resolved in round 5, below): in the error route the node stores interval and gate right after the path, before it loads the error.
  The rebuild stores them after the value. Unchanged by error-literal order, `let` bindings, a `move` closure, an
  epoch constant, an out-of-line or fallible `Cadence::new`, a `fresh` constructor plus field assignment (10 of the 24 orders), or a
  fallible `new(path, value, interval)`.
- `0x57d2200` residual: the gossip instance keeps the 0x30-byte smaller frame of round 3 (`sub rsp, 0xe8` against
  `0x118`). The default value shares a slot with the loader result; in the node it shares with the report fields. The generic
  form does not change this. `0x57d25e0` differs because the RE-012 reader and gossip stand-in are not the RE-015 ones that matched it.

## Round 5: the error-route shape (resolves the `0x57d1dc0` residual)

- Change: the interval is built before the load, `let checks = Cadence::new(5.0);`, and moved into the fallback
  closure (`unwrap_or_else(move |error| .. Self { path: copy, value: default(), checks, error: Some(error), .. })`).
  The not-file route is unchanged. With it, the error route stores path, interval, gate, then loads the error, then
  mtime, value, error, as `0x57d1dc0` does.
- [shapes.log](shapes.log) lists the 11 error-route shapes built this round (generator [shapes.py](shapes.py)). Only the
  captured `checks` (`capchecks`) is accepted. `Cadence::new` inside the closure, before or after `report`, gives the 6-line
  residual of round 4 (`checksfirst`, `valuefirst`, `update`, `tuple`). A `let error`, a field assignment after construction,
  a separate fallback closure or `map_err` plus `unwrap_or_else` give 10 lines. A `match` with or without `return` gives 1,113 B.
  [attempt-r4.log](attempt-r4.log) is the round-4 comparison, kept as the negative control for the old shape.
- [rebuild.py](rebuild.py) runs the RE-012 engine with [packet.json](packet.json) (rule `file_mod_time_tracker.*load_or_default`).
  It searches every unregistered whole FDE of #115 by size and accepts `0x57d1dc0` and (with the caller below) `0x2c7e4d0`, nothing else. It stores
  [bodies.bin](bodies.bin) and [records.json](records.json), and replays them with 5 negative controls, all rejected
  ([offline.log](offline.log)). A second fresh build reproduces the stored result.
- Callees: the regular-file test `0x1500d20`, `modified_time` `0x15027d0`, the reader `0x50dce20` (registered), `Once::call`,
  `unwrap_failed`, `handle_error` and `panic_in_cleanup` have equal sizes. The stand-in writer (297 B against `0x50dd6e0`,
  740 B) and the stand-in `report` (37 B against `0x150b310`, 1,951 B) do not; their identity is not claimed.
- The two RE-012 controls `0x57d37c0` and `0x50dce20` stay accepted, and two compare.py builds are identical
  ([attempt.log](attempt.log)). The gossip instance `0x57d2200` is 986 B against 980 B (109 differing lines, previously 115): the
  same shape does not change its 0x30-byte frame difference.

## Round 5: the IP-overrides instance `0x2c7e4d0`

- [RE-001-foundation-ip-load-2c7e4d0](../RE-001-foundation-ip-load-2c7e4d0/README.md) traced `0x2c7e4d0` (FDE
  `[0x2c7e4d0,0x2c7e9cc)`, Location `file_mod_time_tracker.rs:119:17` at `0x644db68`, callers `0x2aec55f` and `0x2cb7b7f`
  at node.rs:303:96) and rebuilt it as a separate non-generic constructor. That rebuild was unmatched, with 1,052 of
  1,100 B equal outside fields and the residual in the fallback. As a cross-check here, the captured interval in that probe
  gives 1,072 of 1,100 ([ip-load-probe.log](ip-load-probe.log)). The 4 lines left are the epoch stores placed after the value, unchanged by
  `NaiveDateTime::default()`, and its field order is needed for its not-file route.
- In this packet, [harness/src/main.rs](harness/src/main.rs) adds one caller,
  `ip_overrides(file: TrackedPath) -> FileModTimeTracker<IpOverrides>`, which passes `IpOverrides::default`. The callers
  pass only the result slot, the path record and the Location (`rdx`), so there is no captured default. `IpOverrides`
  gains `Default` and a stand-in `Serialize`. The node's serializers `0x2acc860` and `0x2accb90` are behind the out-of-line
  writer `0x26a4e10`.
- Result: `0x2c7e4d0` is 1,276/1,276 B, 1,102 raw-equal, 1,100 of 1,100 equal outside relocation fields, 3 literal
  operands equal, accepted by the engine and registered. Its reader callee compiles to 896 B and is the registered
  `0x26a3930` (896 B). The value drop is the registered `0x2c9ef10` (39 B). The writer and `report` are stand-ins of
  other sizes, as for `0x57d1dc0`.
- Adding this caller leaves `0x57d1dc0` and both RE-012 controls accepted. Two compare.py builds and two engine builds are
  identical ([attempt.log](attempt.log), [offline.log](offline.log)).
- So three node instances (`0x57d1dc0`, `0x2c7e4d0`, `0x57d2200`) share one generic source with one Location. Two
  of them are byte-equal when compiled from it.

## Results and limitations

- Resolved: `0x57d1dc0` is `FileModTimeTracker::<HeartbeatJailing>::load_or_default`, the same source as `0x57d2200`.
  It is generic, instantiated downstream, with the loader inlined for the small value, and the fallback captures an
  interval built before the load. Compiled that way it is relocation-qualified against #115 and registered (1,087 B).
- Resolved: `0x2c7e4d0` is `FileModTimeTracker::<IpOverrides>::load_or_default` from the same generic source (above).
- Not established: the real value types, the stand-in callees above, and the frame of `0x57d2200`.
- `total_function_windows` and all gates are untouched.
- Next question: what moves the `0x57d2200` frame (its value type and the out-of-line loader `0x57d25e0`)?

## Reproduce (repository root)

```sh
p=research/work-items/RE-001-node115-foundation-tracker-load-or-default
python3 -B $p/verify.py                       # 24 static checks, exit 0
python3 -B $p/rebuild.py                      # replay 0x57d1dc0 and 5 negative controls
python3 -B $p/rebuild.py --build work/tld-r   # fresh build must reproduce bodies.bin and records.json
python3 -B $p/compare.py work/tld-a > work/tld-a.log && python3 -B $p/compare.py work/tld-b > work/tld-b.log
cmp work/tld-a.log work/tld-b.log && diff $p/attempt.log work/tld-a.log
python3 -B $p/shapes.py capchecks checksfirst  # optional: rebuild error-route shapes (edits base/ and restores it)
(cd $p && sha256sum -c MANIFEST.sha256)
```
