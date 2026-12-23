# RE-001 #3906: 0x57d1dc0, 0x57d2200, 0x2c7e4d0 and 0x16e5710 are instances of one generic FileModTimeTracker constructor; all four are byte-matched

- Component ID: foundation (`base/src/file_mod_time_tracker.rs`, Location `file_mod_time_tracker.rs:119:17`; issue #3906).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: eb0c057503 (origin/main); round 5 rebased on 66a9542745; round 6 on 366bd49357; round 7 on 7949edc1ad. Static analysis and offline compilation only; the node is never executed.
- Claim status: the call graph, constants, Locations and store order below are observations re-derived by
  [verify.py](verify.py) ([static.log](static.log), 46 checks; 16 added in round 7). That both functions compile from one generic source is an
  inference from the rebuild in [attempt.log](attempt.log). The value types are stand-ins. Round 5: `0x57d1dc0` is
  relocation-qualified (1,087 B, 962 raw-equal, 927 of 927 equal outside relocation fields, 3 literal operands equal) and
  registered as window `node115-i3906-tld-57d1dc0` in `research/byte-windows/transport-p01.json`. The same source,
  instantiated for `IpOverrides`, also matches `0x2c7e4d0` (1,276 B, 1,102 raw-equal, 1,100 of 1,100 outside relocation
  fields), registered as `node115-i3906-tld-2c7e4d0`. Round 6: `0x57d2200` (980 B) is relocation-qualified from the
  same generic with the GossipConfigInner layout and the loader result bound to a named local, and registered as
  `node115-i3906-tld-57d2200` (see [Round 6](#round-6-the-gossip-instance-0x57d2200)). That one source form does not also
  give `0x2c7e4d0`, so the packet builds two configurations; this is an open question about the source, stated below. Round 7: the evm_rpc instance `0x16e5710`
  (1,155 B) and its reader `0x1740070` (857 B) are relocation-qualified and registered as `node115-i3906-tld-16e5710`
  and `node115-i3906-tld-1740070` (see [Round 7](#round-7-the-evm_rpc-instance-0x16e5710-and-its-reader-0x1740070)). No gate changes.
  The second window is not registered from this packet any more: `RE-002-node115-config-median-user-state-readers`
  registered the same function on main first, as `node115-config-median-state-1740070`, with an identical rebuilt body.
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
| `0x57d2200` load_or_default (gossip, round 6, `units16-named`) | 980 B | 980 B | 0 (round 5: 109) | 844 of 844 B, raw 875, accepted |
| `0x57d25e0` load (gossip, round 6) | 488 B | 488 B | 0 (round 5: 133) | 436 of 436 B, raw 448, accepted (already registered by RE-015) |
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

## Round 6: the gossip instance `0x57d2200`

Observations ([verify.py](verify.py), 6 new checks):

- `0x57d2200` takes the path record in `rsi` (create byte at `+0x18`), `&chain` in `rdx` (kept in `rbp`) and the caller
  Location in `rcx`. Its frame is `0x118` bytes.
- The not-file route builds the default at `rsp+0x30` in this order: root_node_ips cap 0 and pointer 1 (`+0x10/+0x18`), 16
  zero bytes (`+0x20..+0x30`), try_new_peers 1 (`+0x40`), chain from `[rbp]` (`+0x42`), reserved length 0 (`+0x38`),
  n_gossip_peers None (`+0`) and split_client_blocks 0 (`+0x41`). These are the GossipConfigInner offsets of
  [RE-012-node115-gossip-config-field-types](../RE-012-node115-gossip-config-field-types/README.md).
- The default and the report fields share `rsp+0x30`. The loader result has its own `0x90`-byte slot at `rsp+0x88`. The
  unwind path drops the default through `0x57e2bd0`.

Changes:

- [harness/src/main.rs](harness/src/main.rs): the gossip stand-in becomes the RE-012 layout,
  `GossipConfig { root_node_ips: Vec<RootNodeIp>, try_new_peers: bool, chain: Chain, reserved_peer_ips: BTreeSet<Ipv4Addr>,
  n_gossip_peers: Option<usize>, split_client_blocks: bool }`. `Chain` has four unit variants, as in `src/node-runtime/src/cli.rs`.
  The default closure lists the fields in declaration order with `chain: *chain`. The not-file stores then come out in the node's
  order. The drop of this type compiles to 45 B, the size of the node's `0x57e2bd0`.
- [base/src/file_mod_time_tracker.rs](base/src/file_mod_time_tracker.rs): `load` starts with `let path = path;`, as
  [RE-015-node115-file-tracker-load-config](../RE-015-node115-file-tracker-load-config/README.md) found. With it the
  generic `load::<GossipConfig>` compiles to `0x57d25e0` (488/488 B, accepted). This revises that packet's inference that
  `0x57d25e0` must be a non-generic function: a downstream generic instance gives the same bytes. Its window stays RE-015's.
  `0x57d1dc0`, `0x2c7e4d0` and both RE-012 controls stay accepted.
- After both changes `0x57d2200` differs only in stack offsets (106 lines, 992 B, frame `0xe8`). In our build the default
  value shares the loader result's slot. In the node it does not.

The form that matches, and its conflict ([forms.log](forms.log), generator [forms.py](forms.py)):

- Binding the result, `let loaded = Self::load(file.path); loaded.unwrap_or_else(fallback)`, gives `0x57d2200` exactly
  (980/980 B, 844 of 844 outside relocation fields, accepted). `0x57d1dc0` stays accepted. Five other bindings of the result
  (a deferred `let loaded;` at the top, before the `if`, before the clone or right before the call, or the load before `checks`)
  give the same result. A binding that also defers `copy` changes all three functions.
- [markers.log](markers.log) is the post-LTO LLVM IR of the out-of-line instance for both forms. As a temporary the
  `[144 x i8]` result alloca has `llvm.lifetime.start/end`. Bound to `loaded` it has none, so LLVM stack colouring cannot
  share its slot. That is the node's `0x118` frame.
- The same binding breaks `0x2c7e4d0` (1,306 B against 1,276, frame `0xb8` against `0xa8`). There the 40-byte value
  slice of the inlined result loses its markers as well. The harness codegen-units count (4, 8, 16, 32 or 256) does not change
  this. Eight other forms (`FnOnce`, `if/else` in either order, one interval shared by both routes, the value first in the
  fallback, a deferred `let value`, a whole `Self` first, one build-mode call) either leave `0x57d2200` unmatched or also
  break the other instances.
- Policy: [packet.json](packet.json) has two configurations of the same harness. `units16` builds the temporary form.
  `units16-named` enables the `named-result` feature, which only switches to the bound form
  (`#[cfg(feature = "named-result")]` in `load_or_default`). Each record in [records.json](records.json) names its
  configuration: `0x57d1dc0` and `0x2c7e4d0` come from `units16`, `0x57d2200` from `units16-named`. Both forms mean the same
  thing. They differ only in whether the loader result is a named local.
  **Not established:** which form the node's source has. One generic source must give all three instances, and neither form
  does. The difference must come from something not yet modelled, such as MIR inlining, the real CGU contents, or the real value
  types.
- [rebuild.py](rebuild.py) now registers 3 windows (3,343 B). It rejects 5 negative controls, and a second fresh build
  reproduces the stored result ([offline.log](offline.log)). Two [compare.py](compare.py) runs, now over both
  configurations, are identical ([attempt.log](attempt.log)).
- Callees of `0x57d2200`: `load` `0x57d25e0` (488 B, registered), the drop `0x57e2bd0` (45 B, equal size), `is_file`,
  `modified_time`, `unwrap_failed`, `Once::call` and `handle_error` are equal in size. The writer `write_to_file::<GossipConfig>`
  (297 B against `0x50df110`, 740 B) and `report` (37 B against `0x150b310`) are stand-ins of other sizes, as for the other
  two instances.

## Round 7: the evm_rpc instance `0x16e5710` and its reader `0x1740070`

Observations ([verify.py](verify.py), 16 new checks, all from #115 bytes):

- `0x16e5710` (FDE `[0x16e5710,0x16e5b93)`, 1,155 B) has one caller, `0x175cf4b` in `0x175ceb0`. The caller stores
  create = 0 at spec+0x18 (`0x175cf31`) and passes Location `0x640f7d0` = `evm_rpc/src/expensive_call_limiter.rs:46:98`
  in `rdx` (`0x175cf39`). There is no captured default.
- The body is the generic pattern: is_file, modified_time, report, unwrap_failed and `Once::call` go through the GOT. The
  writer `0x1740650` and the reader `0x1740070` are called directly. The loader is inlined, as in `0x57d1dc0` and
  `0x2c7e4d0`. The report Location is `0x640b478` (`base/src/file_mod_time_tracker.rs:119:17`), with the template
  `0x43dc01`. The epoch stamp `0xf6401a` is on both fallback routes.
- The not-file default is built at `rsp+0x20` as `16, 0.15, 16, 5.0` (four qwords, 0.15 = `0x3fc3333333333333`). The error
  route writes the last field and the 5.0 interval with one 16-byte store from `0x4536e0` (`{5.0, 5.0}`).
- The value type: the node visitor string is `struct EvmRpcConfig` (`0x480dfc`). Its field names follow at `0x480e73`:
  `max_concurrent_expensive_calls`, `expensive_call_time_limit`, `max_concurrent_get_logs_calls`, `get_logs_time_limit`,
  followed by `evm_rpc_config`. Matching names to the default's order (count, limit, count, limit) and the stored f64
  constants gives `usize, f64, usize, f64`. This is an inference from the order and the constant encodings.
- The reload `0x16e5ba0` (640 B) calls the same reader at `0x16e5c67`. The only other direct caller of the reader is `0x16e58a0` in `0x16e5710`.
  [RE-011-node115-evm-rpc-identity-batch-2/limiter-reload](../RE-011-node115-evm-rpc-identity-batch-2/limiter-reload/README.md)
  interprets that reload.

Change: [harness/src/main.rs](harness/src/main.rs) adds `EvmRpcConfig` with those four fields (derived `Deserialize` and
`Serialize`) and one caller, `evm_rpc_config(file: TrackedPath)`, with the default closure in declaration order. It also takes
the address of `FileModTimeTracker::<EvmRpcConfig>::reload_if_changed`. [packet.json](packet.json) gains a rule for
`read_from_file`. [compare.py](compare.py) adds the three round-7 targets. `base/` is unchanged.

Result ([attempt.log](attempt.log), [offline.log](offline.log)):

| Target | Node | Rebuild | Differing normalized lines | Equal outside relocation fields |
| --- | ---: | ---: | ---: | --- |
| `0x16e5710` load_or_default::<EvmRpcConfig> (`units16-named`) | 1,155 B | 1,155 B | 0 | 991 of 991 B, raw 993, accepted, registered |
| `0x1740070` read_from_file::<EvmRpcConfig> (`units16`) | 857 B | 857 B | 0 | 761 of 761 B, raw 771, accepted, registered |
| `0x16e5ba0` reload_if_changed::<EvmRpcConfig> (`units16`) | 640 B | 640 B | 4 | 557 of 560 B, raw 558, not accepted |

- With the new caller, all three earlier instances, `0x57d25e0` and both RE-012 controls stay accepted. The engine now
  registers 5 windows (5,355 B) and still rejects 5 negative controls. A second fresh build reproduces the stored result.
- [instances.log](instances.log) (generator [instances.py](instances.py)) lists every compiled `load_or_default`,
  `reload_if_changed` and `read_from_file` body of both configurations. Each is checked against every #115 FDE of the same
  length. In `units16` (the loader result as a temporary) the EvmRpcConfig instance is also 1,155 B, but no FDE accepts
  it. Only the `units16-named` body is accepted, at `0x16e5710`.
- This narrows the open question of round 6. The named-result form gives three of the four instances: `0x57d1dc0` (it is
  accepted in both configurations), `0x57d2200` and `0x16e5710`. Only `0x2c7e4d0` (IpOverrides) needs the temporary form,
  where the named form gives 1,306 B. Value size (16, 72, 32 B against 40 B), Drop glue (GossipConfig has it,
  EvmRpcConfig and LatencyJail do not) and an inlined `load` (`0x16e5710` and `0x57d1dc0` inline it, `0x57d2200` does not)
  do not separate IpOverrides from the others. The named form is therefore the better candidate for the shared source.
  The IpOverrides caller (two call sites, node.rs:303:96, path record passed by reference) is the next thing to model.
- `0x16e5ba0` residual: after the reader call the node tests the result tag as a byte (`cmp byte ptr [rsp + 0x80], 0; je`).
  The rebuild tests the dword (`cmp dword ptr [rsp + 0x80], 1; jne`). The branches mean the same thing. `0x16e5710` tests the
  same reader's tag as a dword (`0x16e5872`, `0x16e58aa`), so the node's reload sees the result differently. This is not
  resolved and not registered.
- Callees of `0x16e5710`: the writer stand-in `write_to_file::<EvmRpcConfig>` and `report` have other sizes than `0x1740650`
  (704 B) and `0x150b310`. Their identity is not claimed (`rebuild.py --callees`, [offline.log](offline.log)).

## Results and limitations

- Resolved: `0x57d1dc0` is `FileModTimeTracker::<HeartbeatJailing>::load_or_default`, the same source as `0x57d2200`.
  It is generic, instantiated downstream, with the loader inlined for the small value, and the fallback captures an
  interval built before the load. Compiled that way it is relocation-qualified against #115 and registered (1,087 B).
- Resolved: `0x2c7e4d0` is `FileModTimeTracker::<IpOverrides>::load_or_default` from the same generic source (above).
- Resolved (round 6): `0x57d2200` is `FileModTimeTracker::<GossipConfigInner>::load_or_default`, matched with the loader result
  bound to a named local and registered (980 B).
- Resolved (round 7): `0x16e5710` is `FileModTimeTracker::<EvmRpcConfig>::load_or_default` and `0x1740070` is
  `read_from_file::<EvmRpcConfig>`. Both are matched and registered (1,155 B and 857 B).
- Not established: the real value types (GossipConfigInner follows RE-012's field evidence; EvmRpcConfig takes its names from the
  node visitor strings and its field types are inferred; the others are stand-ins), the
  stand-in callees above, and one source form that gives all four instances (rounds 6 and 7; the named form gives all but `0x2c7e4d0`), and the
  byte tag test in `0x16e5ba0`.
- `total_function_windows` and all gates are untouched.
- Next question: why does the IpOverrides instance `0x2c7e4d0` keep the lifetime markers on the result local when the
  other three instances lose them under the named form (round 7)? Its two callers at node.rs:303:96, the node's own CGU
  contents and MIR inlining of `unwrap_or_else` are untested.
- Round 6 left [MANIFEST.sha256](MANIFEST.sha256) with only 3 entries. Round 7 lists every packet file again.

## Reproduce (repository root)

```sh
p=research/work-items/RE-001-node115-foundation-tracker-load-or-default
python3 -B $p/verify.py                       # 46 static checks, exit 0
python3 -B $p/rebuild.py                      # replay the 5 stored windows and 5 negative controls
python3 -B $p/rebuild.py --build work/tld-r   # fresh build must reproduce bodies.bin and records.json
python3 -B $p/compare.py work/tld-a > work/tld-a.log && python3 -B $p/compare.py work/tld-b > work/tld-b.log
cmp work/tld-a.log work/tld-b.log && diff $p/attempt.log work/tld-a.log
python3 -B $p/shapes.py capchecks checksfirst  # optional: rebuild error-route shapes (edits base/ and restores it)
python3 -B $p/forms.py base letres          # optional, round 6: result forms for all targets (edits base/, restores it)
python3 -B $p/forms.py --markers base letres  # optional, round 6: lifetime markers of the gossip instance (markers.log)
python3 -B $p/instances.py work/tld-i > work/tld-i.log && diff $p/instances.log work/tld-i.log  # round 7
(cd $p && sha256sum -c MANIFEST.sha256)
```
