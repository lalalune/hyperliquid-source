# RE-012: caller- and data-backed function inventory of node-runtime in node #115

- Component: `node-runtime` (issue #3927). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up node-runtime, so that `total_function_windows` is a count from rules
  and not a guess?
- Claim status: the set is an observation under the rules below. Membership of C rows and the owner of
  registered windows are provisional (see "Limits").

## Rules

Functions are the 135,313 complete `.text` FDEs, decoded by
[RE-001 function owners](../RE-001-node115-function-owners/README.md) (`decode.py`, `features.py`). A
caller of a function is a direct call, a RIP-relative address reference, or a function that references a
`.data.rel.ro` vtable holding it (drop slot or method).

| Set | Rule |
| --- | --- |
| A | Registered window with component `node-runtime` and no `dependency` tag. The registered owner is kept. |
| B `own-location` | Not registered. Its only non-travelling first-party panic Locations are `node/src/` files of node-runtime (`node/src/consensus/` is consensus). |
| B `own-location-majority` | Not registered. More node-runtime Locations than of any other first-party component. |
| B `own-location-upward` | Not registered. node-runtime Locations, and the other Locations are all `base/` (foundation) or `net_utils/` (transport). Those crates cannot depend on `node`, so code from `node/src` can only reach a function compiled in `node`. |
| C | Not registered, no panic Location at all, and every caller is in A, B or C (repeated until nothing is added). A-windows that the owners table proves belong to someone else do not admit callees. |
| C own-type-serde | Not registered; derived serde code of a node-runtime type whose only Locations are inlined vendored serde helpers. Listed by hand in `OWN_TYPE_SERDE` of inventory.py; verify.py requires the function to load the `expected` &str slot reading `struct <Type> `, the type to be defined in the named node-runtime source file, and every caller to be counted. Only `0x4847fc0` (913 B, `VisorTimeLock` visit_seq, slot `0x649a178` = "struct VisorTimeLock with 4 elements", `src/node-runtime/src/time_lock/monitor.rs`); until this run it was a library row although the owners table proves it node-runtime (own-type). |
| library (not counted) | As C, but with a Location of a vendored or forked crate. |
| open (not counted) | As C, but with only `/rustc/` library Locations (for example the 40,220-byte `0x55ea030`, a derived `Clone` with `btree/map.rs` `clone_subtree` that `node.rs:608` uses to copy ABCI state: the type is not node-runtime's), or a proved other owner in `owners.tsv.gz`. |

[inventory.py](inventory.py) applies the rules; [inventory.tsv](inventory.tsv) lists every row with its rule,
note, and the owners-table verdict for comparison.

## Result

| Set | Functions | Bytes | Compared |
| --- | ---: | ---: | ---: |
| A registered | 872 | 699,035 | 872 (872 raw-equal), 699,035 B |
| B own-location | 12 | 131,858 | 0 |
| B own-location-majority | 14 | 226,391 | 0 |
| B own-location-upward | 3 | 21,102 | 0 |
| C private callee | 0 | 0 | 0 |
| C own-type-serde | 0 | 0 | 0 |
| **Counted** | **901** | **1,078,386** | **872** |
| library, only node-runtime callers | 0 | 0 | not counted |
| open | 1 | 40,220 | not counted |

The [peer IP builder](../RE-012-i3927-computed-ips-placement/README.md)
at 0x5b2aa70 adds one A row through the calls at 0x2af7272 and 0x4dfe807.
The [recount](computed-ips.log) leaves 29 B rows and 15 disputed owners.

The [RPC reply](../RE-012-i3927-rpc-reply-placement/README.md)
at 0x5a5dbc0 adds one A row from the request task at 0x5a60a50.
The [recount](rpc-reply.log) leaves 29 B rows and 15 disputed owners.

The [map quorum check](../RE-012-i3927-map-quorum-placement/README.md)
at 0x56471b0 adds an A row through four gossip call sites. The
[recount](map-quorum.log) leaves 29 B rows and 15 ownership disputes.

The [freeze writer](../RE-012-i3927-freeze-writer-placement/README.md)
at 0x4fcb590 resolves the last size mismatch in A. The
[recount](freeze-writer.log) leaves all 29 B rows without windows
and preserves the 15 ownership disputes.

The [request builder](../RE-012-i3927-request-builder/README.md) adds
one A row at 0x38d9c60. Three runtime builders use its slot. The runtime
CLI implements its expiry policy and consensus shares the function.
The [recount](request-builder.log) leaves 30 unmatched and 15 disputed.

The [NV history merges](../RE-012-i3927-history-merge-placement/README.md)
at 0x5acfd40 and 0x5ad0110 add two A rows. Each has two runtime callers
and one consensus caller. The foundation lead comes from inlined L1Map
operations. The [recount](history-merges.log) retains the 15 disputed
registrations and 30 unmatched bodies.

The [boxed gossip polls](../RE-012-i3927-connection-polls/README.md)
at 0x2ad5980 and 0x2ad6560 move from B to A. The [recount](connection-polls.log)
adds 6,076 bytes after placement. The 15 ownership disputes remain.

[Both listener polls](../RE-012-i3927-listener-bind-polls/README.md) at
0x2a64130 and 0x2b905a0 now match all 5,449 bytes after placement.
[The recount](listener-polls.log) keeps the same 895 functions, 15 ownership
disputes and four unregistered direct targets.

The [CLI future destructor](../RE-012-i3927-cli-drop-glue/README.md)
at 0x2a9ae10 moves the last C row into A. The [recount](cli-drop.log)
adds 1,710 compared bytes without changing the denominator or resolving
the 15 ownership disputes. With no C rows, verification stopped at
`next()` while selecting a B caller for the negative control. The verifier
now replays the former C classification in a temporary copy for those
controls. It checks that the original caller rule holds before dropping
the B caller or shifting the start. The measured rows stay unchanged.

The [connection work cleanups](../RE-012-i3927-connection-work-drop/README.md)
at 0x2aa59f0 and 0x2aa7750 add 2,412 bytes to A. The two connection
polls each reach one specialization twice. The [checks](connection-work.log)
leave both polls among 35 unmatched functions and retain 15 disputed
registrations.

The [suspended startup cleanups](../RE-012-i3927-suspended-startup/README.md)
at 0x2aa1170 and 0x2c8d400 add 2,084 bytes to A. Each has two counted
startup callers and a separate wrapper. The [inventory checks](suspended-startup.log)
still leave 35 unmatched functions and 15 disputed registrations.

The [boxed startup cleanup](../RE-012-i3927-nested-startup-drop/README.md)
at 0x2c85400 adds 1,504 bytes to A. It has two counted callers and a third
wrapper registered under consensus. The [new comparison](nested-startup.log)
leaves 35 unmatched functions and all 15 disputed registrations open.

The [outcome metadata lock](../RE-012-i3927-outcome-lock-placement/README.md)
at 0x25034f0 moves from open to A. [Recounting](outcome-lock.log) adds
1,347 bytes to both the inventory and the compared bytes. The 35 unmatched
functions, 15 ownership disputes and open row at 0x55ea030 remain.

The [NV stream admission helper](../RE-012-i3927-nv-stream-admission/README.md)
at 0x5a89540 adds one 660-byte function to A. Its caller uses a GOT slot.
The [new checks](admission.log) leave 35 unmatched functions and all 15
ownership disputes open.

The [#3927 rerun](refresh-3927.log) on `f7ff93846f2` adds two registered
windows at `0x4dfe550` (374 bytes) and `0x561b550` (767 bytes).
Both have raw-equal comparisons. Neither was previously counted. The
remaining 35 counted functions still span 394,834 bytes. The two open
rows and the 15 disputed registrations remain separate ownership questions.

The [artifact startup](../RE-012-i3927-artifact-start/README.md)
at 0x4ec71b0 moves from B to A. Its 2,119 bytes agree after one synthetic
branch weight and 73 placements. The comparison includes both callers,
the updater table and four source Locations. See [the checks](refresh.log).

The [step sampler](../RE-012-i3927-step-sampler/README.md) at 0x5b2a130
moves from B to A. Its 2,353 bytes agree after scheduling one IR address
calculation and placing 30 relocation fields. Its five incoming calls are
outside the counted functions. [Verification](refresh.log) keeps the same
886 functions and the same denominator in bytes.

The [peer work destructor](../RE-012-i3927-peer-work-drop/README.md)
at 0x5a49fd0 adds 654 bytes to both the counted and compared totals.
The own-location stream calls it twice. Its additional peer-task caller
had kept it out of the private-callee set.

The #3927 refresh on `8b933abf8a7` with the three new node-runtime windows
adds two cancellation paths, [0x2ac07c0](../RE-012-i3927-two-await-drop/README.md)
and [0x2ca4090](../RE-012-i3927-async-cleanup/README.md). The [consensus
listener](../RE-012-i3927-consensus-port-accept/README.md) at 0x2cc02d0 moves
from B to A. These add 4,391 bytes of placed comparisons. No helper or
independent link equivalence follows from those placements.

The 29 B rows without windows span 379,351 bytes. The restore and loader startup pair 0x2ae41e0 and 0x2cde430
remain in B. See [the replay](refresh.log) for binary and ownership checks.

## Earlier inventories

The rerun on `d6bea739e5` (2026-12-26) adds two registered starts, `0x48d0280` and
`0x5a5ae00`. Eight starts leave the count. Four are registered to action-wire, three
carry foundation dependency tags, and `0x548ce30` is registered to ABCI. The call
from `0x5a6bfb0` remains. A registered function can no longer enter as a private callee.

The preceding count was 889: 195 raw-equal, 639 equal only outside relocation
fields, 0 differing and 55 not compared. Rerun of 2026-12-25 on main `10aff042f7` after a catalogue run (#3929):
the previous count was 889. New counted rows: `0x4fbcb40`, `0x4fbe360`, `0x5b8daf0`. No longer counted: `0x4fc6ad0`, `0x4fc92c0`, `0x57e77f0`,
because they are now registered to another component or as a dependency, or are no longer reached only from counted rows.
Registered since the last run, already counted or listed before: `0x51cf360`, `0x5a5d5a0`, `0x5a69e60`, `0x5a81650`, `0x5a897e0`.

The earlier runs, newest first. The previous count was 889, rerun on main f64066e846 (2026-12-25; 866 before: 31 rows join, 8 leave).
828 are compared (594,077 B): 195 raw-equal and 633 equal outside relocation fields. 61 functions (465,820 B) are not
compared. Owner fix of 2026-12-25 ([copy registration](../RE-001-node115-exact-copy-registration/README.md)): the drop-glue
copies `0x2abfc90` and `0x2ca3ab0` leave, because the hourly copy job had dropped their recorded rust-core tag.

The rest of this section describes the previous refresh (866 functions). 796 are compared (543,088 B): 197 raw-equal and 599 equal
outside relocation fields. 70 functions (482,333 B) are not compared; 54 of them (453,893 B) hold node/src
Locations. Six A windows have no comparison credit: the listener bind polls `0x2a64130` and `0x2b905a0` and the
wave34 lock `0x4fc4770` are registered but have no comparison in research/catalogue/byte-coverage.json, and `0x4fc6ad0`,
`0x4fc92c0` and `0x4fcac10` are unmatched same-extent candidates. Since the 890 refresh (66fafcc71f), A grew by 26 rows
and lost one: former C rows 0x2502780, 0x2502b50, 0x2502f40, 0x4d6d450, 0x4d6d890 and the VisorTimeLock visit_seq
0x4847fc0 (the only C own-type-serde row; verify.py now probes it as such so its control stays non-vacuous), former B rows
0x2ae3cc0, 0x4d56d10, 0x5444cb0, 0x595b520, 0x59ed8f0, former open rows 0x2754e50, 0x2c7ee90 and the eight profiled read/write
lock constructors of wave19 (0x2503a40-0x25055d0, 0x567bd50, 0x567c260), the former library row 0x595a6b0 (replica line
writer), and new rows 0x2a94660 (the dcopy, now registered node-runtime), 0x4fc99a0, 0x595ac30 and 0x5a6dd30;
node115-xcopy-277fc00 left A (the copy job re-owned it to storage). 42 rows left the table, nearly all after registrations
with a `dependency` tag (rust-core drop glue, vendored rocksdb/tokio/rmp-serde code, foundation rmp-serde option readers)
that the A rule does not count: 37 C, the library rows 0x2b149d0/0x52e56d0, the open row 0x4d9a8d0 (foundation) and the B row
0x5961a30 (visor time-lock file numbers, registered node-runtime with a rust-alloc tag: an in-place Vec::from_iter whose
node/src filter closure is inlined). The open row 0x25034f0 (1,347 B) sits next to the wave19 constructors and is still
unregistered. Since the 891 refresh (e928f2d3de), A grew by 13 rows
net: the async future drops 0x2a973a0, 0x2ac67f0, 0x2ca8ff0, the wave34 locks 0x4fc3dc0, 0x4fc4770, 0x4fc92c0, the release record reader 0x15a20a0,
the former C rows 0x2aa2510, 0x2aa5eb0, 0x2c83b40, 0x2c8e280, 0x2c90c60, the former B row 0x2ae1360 and the two
gossip_rpc_request polls 0x2ae0100/0x2cb1eb0 (former B rows, moved from transport in 354452a9e5); 0x2a94660 (transport
dcopy) and 0x5a44990 (consensus dcopy) left A. Rows registered to other components left the table: B 0x2b69d20,
0x5a6a640 (transport exchange polls), C 0x235ccf0 (foundation), 0x2c8a330 (transport), 0x3dcded0 (l1-shared), 0x51eab50
(now node-runtime with a rust-alloc tag, so library), 0x5a45720 (rust-core tag), open 0x2c7e9d0, 0x2c7f100, 0x57d27d0
(foundation FileModTimeTracker instances) and library 0x27400b0 (evm-rpc); 0x57e77f0 is a new C row. Fix in this refresh: summarize() counted any same-extent window as
compared; it now requires relocation_qualified or raw_equal (the old rule would have said 762). Since the 744 refresh
(e11f7bf5e5), A grew by 18 rows: the eleven serde_json Map deserialize_any readers of the artifact types
(b4d96b0914, 0x1578650-0x157bf20 and 0x4e26290-0x4e296b0), the GasPaid JSON writers 0x3bef8c0/0x547a3f0 (f1160baa1a),
the profiled-lock windows 0x4fc4e60/0x4fc62e0/0x4fc6ad0/0x4fcac10 (wave34), the exact copy node115-xcopy-2437740
(its owner moved back to node-runtime), and the drop 0x2abfeb0 (former C); node115-xcopy-51b5f10 left A, the tokio
library row 0x581a2d0, the alloc open row 0x5ba2240 and the C row 0x50ee2b0 left the table, and 0x54403d0/0x5acc1a0 are new C rows. Since the 741 refresh (754f6a933d), A grew by 3 new rows: the coroutine drop 0x5a3a360 (node115-nr-coroutine-drop-313-5a3a360, caller 0x5a5e290) and the differing-callee copies node115-dcopy-2dd8990/node115-dcopy-2dde540 (137 B each, owner node-runtime from their own callers; owners.tsv names consensus for all three, recorded in inventory.tsv). Since the 870 refresh (fb284c47da), one B own-location row moved to A: the gossip config loader 0x5644fd0 (4,139 B, node/src/gossip_config.rs:60), registered by 8bbea9d4e7. Since the 869 refresh (6f961674e5), A grew by 3 rows: the binary download 0x15a12e0 (registered under node-runtime, new to the table) and the coroutine drops 0x2ac25f0/0x2ca6190 (former C); the rmp_serde and tokio library rows 0x2244970/0x2e4b110 and the alloc open row 0x51d6870 left after their dependency registrations. Since the 857 refresh (b4116fd18e), A grew by 13 rows: 16 new registrations (former C, library and open rows, among them the IpOverrides rmp_serde readers 0x1bb2790/0x49eea80, the profiled read 0x4fc1160 moved here by the info-api caller walk, and the gossip connect drops 0x2c83740/0x5a3c2b0) less 3 rows that left (the copy job re-owned node115-xcopy-5953470; 0x2360050 and 0x5ba1c90 are no longer reached). Comparison counts read research/catalogue/byte-coverage.json, which was regenerated locally with make catalogue before the run (the committed copy predated these registrations; it is not committed here). Since the 851 refresh (abb2fd0d56), A grew by 31 rows (new registrations of former B, C, library and open rows), and two
exact-copy windows left it: the hourly copy job now takes a copy's owner from its own callers, so
`node115-xcopy-2437740` is info-api and `node115-xcopy-51b4620` is bridge.

## Earlier checks that do not use the rules

[verify.py](verify.py) checks the table against the binary only (not the registry, so later registrations do not
change its verdict): every row is a complete FDE, every B row fits its Location rule, every C row has no Location
and only counted callers, and the totals equal `summary.json`. Negative controls: removing one B seed breaks the
caller rule of some C row, and moving one C start by 4 bytes is rejected. [checks.py](checks.py):

- 98 of the 99 functions of the Location closure
  ([RE-012 closure](../RE-012-node115-node-runtime-closure/README.md)) are in A or B. The other one,
  `0x564a680` (101 B, `hl_node.rs`), is registered under abci and stays there.
- 15 A windows (842 B) are proved by the owners table to be copies of other owners' windows (13 / 572 B foundation,
  2 / 270 B sysroot:core); see the owner review below. They are counted here because they are registered under node-runtime.

## Drop glue tagged rust-core (2026-12-18)

The owners table proved 123 registered node-runtime windows (49,294 B) to be drop glue: 31 are the first slot of a
vtable (rule `drop-slot`) and 92 have the same code and call destinations as such a slot or as a registered
`rust-core` drop window (rule `copy`). 119 labels name drop glue; the other four are masked twins of drop slots.
RE-001 files drop glue under `sysroot:core` (its *Conventions*), and the registry tags such windows
`dependency: rust-core` (for example `0x18848c0`). These 123 now carry that tag and keep component node-runtime, so
they are no longer first-party credit or part of this inventory; they are rows of RE-001 `moved-windows.tsv`. Ids,
extents, labels, sources and evidence are unchanged. Their code is the drop of node-runtime values (the stand-in
type names hide which); that is an inference from their callers, not checked per window.

2026-12-23: `0x2a98d90` (33 B, `node115-fp-serve-future-drop-2a98d90`, registered 2026-12-22 by
RE-001-node115-foundation-serve-future-drop) is the drop glue of the node startup serve async block; the owners table
proves it `sysroot:core` (rule `drop-slot`, checks.py). Following the rule above it now carries `dependency:
rust-core` and keeps component node-runtime; id, extent, label, source and evidence are unchanged.

## Owner review of the foundation copies (2026-12-18)

The owners table proved 23 A windows (4,052 B) to be copies of foundation windows (same masked code and the same
call destinations as the L1Map drops `0x2308d40`, `0x29339e0` and the drop pad `0x29e5d40`).
[copy_callers.py](copy_callers.py) lists every direct caller of each, with the caller's owners-table row and the
panic Locations it loads ([copy-callers.log](copy-callers.log)). Observed:

- 7 windows are called only from l1 code: `0x2ac02a0`, `0x563e320` (callers load `l1/src/spot_meta.rs` or
  `l1/src/qtys/impl_wei.rs`), `0x2ca3780` (`impl_wei.rs`), `0x2c8f7c0`, `0x562aa20` (`l1/src/perp_meta.rs`),
  `0x53d86e0`, `0x53d8960` (`l1/src/dex_registry/clearinghouses.rs`). No caller loads a node/src Location.
- 3 exact copies, `0x44df5b0`, `0x44e5090`, `0x5b1b8a0`, have callers with no Location and no node-runtime owner
  (two unknown, two `sysroot:core` leads).

These 10 (3,480 B) moved from node-runtime to foundation, the owner the copy rule proves; they are rows of
RE-001 `moved-windows.tsv`. Ids, extents, labels, sources and evidence are unchanged. The other 13 (44 B drop pads)
stay: four have a caller with node/src evidence (`0x4e4fb10` `artifact.rs`, `0x50ef6a0` IndexedArtifactSerde
strings, `0x5a451c0` `abci_latency_sampler.rs`, `0x5a5aca0` `gossip_config.rs`), `0x4f32980` has a node-runtime-lead caller, `0x4e52310` has foundation and hashbrown leads as callers
(the first is called by the node-runtime lead `0x4d518c0`),
and seven are called from `0x2a51460`, `0x4fc08b0` and `0x4fbcb40`, whose owner is not settled. Inference: the
stand-in labels (`S417`, `OptVec40OrBTree`) hide an L1Map type; whose type it is was not checked.

The earlier review is recorded in [offline.log](offline.log).

## Limits

- Not searched: node-runtime code inlined completely into another component's function, and node-runtime
  functions without a Location that are called from outside the set (shared helpers). Both would raise the count.
- C admits generic instantiations over other components' types when only node-runtime calls them and they carry
  no Location. The former C row, `0x2a9ae10`, has a node-runtime lead in the owner table
  because its only caller is `0x2ae1690`. This inference is provisional.
- The registered set follows the registry at the revision in [refresh.log](refresh.log).
  Rerun `inventory.py --write` after owner moves.
