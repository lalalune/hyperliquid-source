# RE-011: caller- and data-backed function inventory of evm-rpc in node #115

- Component: `evm-rpc` (issue #3922). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up evm-rpc, so that `total_function_windows` is a count from rules
  and not a guess?
- Claim status: the set is an observation under the rules below. It is a lower bound (see the Limits section).

## Rules

The rules and scripts are those of
[RE-012 node-runtime function inventory](../RE-012-node115-node-runtime-function-inventory/README.md),
with `ME = evm-rpc`. Functions are the 135,313 complete `.text` FDEs decoded by
[RE-001 function owners](../RE-001-node115-function-owners/README.md). A caller is a direct call, a
RIP-relative address reference, or a function that references a `.data.rel.ro` vtable holding it.

| Set | Rule |
| --- | --- |
| A | Registered window with component `evm-rpc` and no `dependency` tag. |
| B `own-location` | Not registered. Its only non-travelling first-party panic Locations are `evm_rpc/src/`. |
| B `own-location-majority`, `own-location-upward` | As in RE-012. For upward, the other Locations must all belong to crates that `evm_rpc` may use and that cannot use it: base, bincode_fork, db, net_utils, global_constants and l1 (every component except node-runtime, consensus and info-api). No row needed these two rules. |
| B `closure-body` | Not registered, and listed in [closure-bodies.tsv](closure-bodies.tsv) with a caller chain that the script checks: the body has only one caller, a std shim; the shim has only one caller, a lock helper; the helper has only one caller, a counted evm-rpc row (the origin). The closure type is defined at the origin, so its body is evm-rpc code. The helper and shim are generic code of other crates and are not counted. |
| C `typed-callee` | Not registered, panic Locations only from `/rustc/`, and listed in [typed-callees.tsv](typed-callees.tsv): its only caller is a counted row, and it calls (directly or through a `.got` slot) a registered first-party function with no dependency tag. A generic std or crate instance cannot name that callee except through a type or closure supplied by its caller, so the body is that caller monomorphization. A generic first-party helper that reaches a first-party function only through its type parameter is not admitted: base `FileModTimeTracker<T>` instances are registered as foundation, including `load_or_default` 0x16e5710 for EvmRpcConfig, so the reload 0x16e5ba0 of the same type stays `open`. [verify.py](verify.py) checks every condition with GNU objdump and readelf. |
| C | Not registered, no panic Location, and every caller is in A, B or C (repeated until nothing is added). A windows that owners.tsv proves belong to someone else do not admit callees. |
| library (not counted) | As C, but with a Location of a vendored or forked crate. |
| open (not counted) | As C, but with only `/rustc/` Locations, or a proved other owner in owners.tsv. |

[inventory.py](inventory.py) applies the rules, [inventory.tsv](inventory.tsv) lists every row with the
owners-table verdict, and [summary.json](summary.json) holds the totals.

## Result

| Set | Functions | Bytes | Compared |
| --- | ---: | ---: | ---: |
| A registered | 188 | 249,976 | 188 (13 raw-equal), 249,976 B |
| B own-location | 3 | 33,656 | 0 |
| B closure-body | 2 | 15,472 | 0 |
| C private callee | 1 | 1,174 | 0 |
| C typed callee | 0 | 0 | 0 |
| **Counted** | **194** | **300,278** | **188** |
| library, only evm-rpc callers | 3 | 27,852 | not counted |
| open | 1 | 640 | not counted |

`total_function_windows` for evm-rpc is 194: 13 raw-equal, 175 equal only outside relocation
fields, 0 differing and 6 not compared. Rerun of 2026-12-25 on main `10aff042f7` after a catalogue run (#3929):
the previous count was 192. New counted rows: `0x2a35190`, `0x2a4dc20`. No counted row left.
Registered since the last run, already counted or listed before: `0x232dff0`, `0x2a1fd20`, `0x2a2a0e0`, `0x2a39b80`, `0x2a3e430`, `0x2e375a0`.
Both typed callees are registered now, so `verify.py` runs that rule's controls on the listed functions, not on a C row,
and has a control that the listed function is accepted.

The earlier runs, newest first. The previous count was 192. 178 are compared (219,126 B): 13 raw-equal and 165 equal
outside relocation fields; 2 more are registered but not yet in the catalogue (0x29e8830 log-scan drop, 0x2e38640
router lookup). 14 counted functions (78,688 B, incl. those 2) are not compared. The seventh rerun (main `ad09483ebf`) follows main's
registrations of 24 Dec: 10 B/C rows and one new row became registered evm-rpc windows (0x16eeaa0, 0x2502450, 0x29e8830,
0x2a225c0, 0x2a238e0, 0x2a26d40, 0x2b215d0, 0x2b29f80, 0x2d062f0, 0x2d06f90, 0x2e38640); 9 C rows (0x1700bd0, 0x17023b0, 0x173ea10, 0x1d782c0,
0x234ae90, 0x29f5f00, 0x2a00be0, 0x2a04660, 0x2a18f20) and 3 library rows (0x17094b0, 0x173f540, 0x22d7a70) were registered
with a dependency tag and leave the count; library rows 0x1707010, 0x173edc0 and 0x1f91a70 are no longer reached only
from evm-rpc. Review note: 0x2a04660 (5,208 B) is tagged vendored-crates by RE-011-node115-call-tx-env (nonce fill from
CacheDB, then alloy-evm 0.37.1 TryIntoTxEnv); kept as registered. The sixth rerun (main `f0f08db722`) adds 0x2a35640
(1,950 B, profiled read of the system transaction sender, registered as an evm-rpc window by
[RE-011 lookup placements](../RE-011-node115-i3922-lookup-placements/README.md); its inlined panic Locations name the assets source,
the owner column records that). The same packet replaced the bodies of 0x2a0bf50 (894 B) and 0x2a0acc0 (1,639 B) with
placed bytes whose relocation fields come from #115, so these two and 0x2a35640 now count raw-equal (13, was 10).
The fifth rerun (main `fffb7793dd`) resolves two
of the three `open` rows with the typed-callee rule: 0x2a39b80 (1,856 B, only caller eth_getStorageAt handler 0x2a1f3b0; net_utils
RwLock read with the blocked-writer delay recorder 0x4771f70, then EVM storage_ref 0x43c89a0) and 0x2a3e430 (1,825 B,
only caller eth_balance handler 0x2a2b890; same lock, then Table<Address, Account>::get 0x3d48970). The library row
0x17019e0 left the list because main registered it (foundation, vendored-crates). Inference: the two lock bodies are
closures of the evm_rpc.rs:454 handlers; FileModTimeTracker<T> instances are registered as foundation (0x16e5710 is load_or_default of EvmRpcConfig itself),
so 0x16e5ba0 (640 B, FileModTimeTracker reload of EvmRpcConfig: string "Error updating FileModTimeTracker for", only
caller expensive_call_limiter select 0x175d250, calls read_from_file::<EvmRpcConfig> 0x1740070) is left `open` for
the foundation lane; the registry itself is split here (read_from_file::<EvmRpcConfig> 0x1740070 is evm-rpc,
write_to_file::<EvmRpcConfig> 0x1740650 foundation). Earlier reruns: on the third rerun the 6 registered
windows 0x173fb60, 0x1740070, 0x17404d0, 0x1740580, 0x17433f0 and 0x2dd79c0 became compared after the
catalogue byte-coverage.json listed them. The fourth rerun adds 0x16bff00 (158 B, registered by
[RE-012 agy transport evmrpc b1](../RE-012-node115-agy-transport-evmrpc-b1/README.md) as an evm-rpc window). Registered windows with a
`dependency` tag are not counted (on 2026-12-23 the alloy/ruint readers 0x1e5e8e0, 0x29a0530, 0x29aec70
and 0x29fee40 got the tag `vendored-crates`, and the revm-database CacheDB windows 0x294e890 and
0x2950340 got it on the second rerun). The 15 B rows are the uncompared
functions with an `evm_rpc/src` Location: the eth_sendRawTransaction forwarder 0x17480e0, evm_store
0x232dff0, the handlers 0x2a1fd20 0x2a225c0 0x2a238e0 0x2a26d40 0x2a2a0e0 0x2a2cb70, the evm_rpc.rs:466
closures 0x2b215d0 0x2b29f80, the request polls 0x2d062f0 0x2d06f90 and the router functions
0x2e375a0 0x2e38640 0x2e3cb60. The library rows are mostly jsonrpsee-core (17), then tokio, serde_json and
the hyper fork.

The two B closure-body rows are the EVM-executing leaves 0x2a07040 (10,343 B) and 0x2a098b0 (5,129 B).
Each is reached only as: evm_rpc.rs:466 closure 0x2b29f80 / 0x2b215d0 (B own-location) -> foundation
lock helper 0x29c87b0 / 0x29c1ee0 (registered `foundation`) -> std shim 0x2a52d40 / 0x2a4dc20 -> leaf
(first shown in [RE-011 mapped inventory](../RE-011-node115-evm-rpc-mapped-inventory/README.md)). Before this
rule no row admitted them: their only Locations are inlined sysroot and revm-handler ones, so the Location
rules give nothing. Admitting them adds five C rows that only the leaves call (0x22b1f80 416 B,
0x2a00be0 1,207 B, 0x2a04660 5,208 B, 0x2a05ac0 1,174 B, 0x2a18f20 433 B) and two library rows (revm
`Handler::run` 0x2962aa0 19,117 B and 0x2a2ffe0 5,573 B, not counted). Inference, not proved: 0x2a04660
loads accounts (it calls revm `JournalInner::load_account` 0x294e890) and drops alloy transaction-request
parts, and 0x2a05ac0 calls `Handler::run` and maps the result into an RPC error enum (tags 0x11..0x15).
They may be monomorphized reth or revm library code rather than evm-rpc source. As C rows they are counted
under the same rule as the other private callees. Total 183 -> 190 (+23,910 B).

## Checks that do not use the rules

[verify.py](verify.py) checks the table against the binary only (not the registry): every row is a complete
FDE, every B row fits its Location rule, every C row has no Location and only counted callers, and the totals
equal summary.json. It also checks every B closure-body chain. Negative controls: removing the B row named as the caller of a C private-callee row (since the seventh rerun
the only such row is 0x2a05ac0, caller 0x2a07040; the first own-location row no longer has a C callee) breaks the caller rule
of that C row, moving one C start by 4 bytes is rejected, and a wrong shim or origin breaks the closure
chain. All four controls fire, and there are no failures.
[checks.py](checks.py):

- All 48 functions of the Location closure
  ([RE-011 closure](../RE-011-node115-evm-rpc-closure/README.md)) are in A (33) or B (15).
- Against the reachability inventory of [RE-011 owned inventory](../RE-011-i3922-evm-rpc-owned-inventory/README.md):
  4 counted rows (2,058 B) are not among the 3,908 functions reached only through evm_rpc roots. 99
  referrers-only functions are not counted here: they are registered under another component or as a
  dependency, or they carry a Location.
- 16 A windows (2,506 B) are drops of evm-rpc handler futures (cancellation paths: 0x174dad0 and
  0x29ea680..0x29ebee0) that owners.tsv gives to `sysroot:core` by its drop-slot rule. They stay counted:
  like the node-runtime async-future drops, they are drop glue of evm-rpc types. If they moved out, the
  denominator would become 178.

The rerun after [RE-011 log bloom filters](../RE-011-i3922-evm-rpc-log-bloom-filters/README.md) moved four
former C rows (0x1452780, 0x14528e0, 0x1452960, 0x1452d50: alloy library code) to dependency windows.
The rerun after [RE-011 url query drop](../RE-011-i3922-evm-rpc-url-query-drop/README.md) drops C row 0x174ed40
(url drop glue, now a dependency window); 0x2d087e0 (B) and 0x29ead60 (C) are now registered evm-rpc windows (A).
The rerun after [RE-011 json from_str](../RE-011-i3922-evm-rpc-json-from-str/README.md) drops C rows 0x1d78040 and
0x1d78580 (serde_json::from_str instances, now dependency windows), and the rerun after
[RE-011 tokio timeouts](../RE-011-i3922-evm-rpc-tokio-timeouts/README.md) drops 0x16f6bc0 and 0x2b13e50
(tokio::time::timeout instances). The next rerun drops 0x16cb760 (11 B), registered by rust-core as a
`<&T as Debug>::fmt` forwarding thunk (dependency).

All commands and outputs are in [offline.log](offline.log).

## Limits

- Not searched: evm-rpc code inlined completely into another component function, and Location-free
  evm-rpc helpers that are also called from outside the set. Both would raise the count.
- C admits generic instantiations over other component types when only evm-rpc calls them.
- A, and therefore the total, follows the registry at the commit in offline.log. Rerun
  `inventory.py --write` after owner moves or new registrations of evm-rpc functions.
