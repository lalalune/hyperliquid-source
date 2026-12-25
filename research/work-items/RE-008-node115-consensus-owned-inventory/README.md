# RE-008: caller- and source-backed consensus function inventory

- **Component:** consensus (issue #3926). **Target:** node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data.
- **Claim status:** extents, source paths and references are observations. Ownership is an inference, stated per
  class. No gate changes. `total_function_windows` is 816 under the counting rule of [total.py](total.py) (section
  "Total"); 55 listed rows (184,033 B) are not counted.

## Result

The set has 871 functions (snapshot of the live registry at origin/main 90f415da69, 2026-12-25, with the windows of RE-008-node115-block-bundle-check and RE-008-node115-timeout-chain-join). [inventory.tsv](inventory.tsv) holds the 800 in
the first five classes, `std-inlined` and `decided-consensus`, which `tools/catalogue.py` counts as consensus scope. [candidates.tsv](candidates.tsv) holds the
other 71. The set starts from the consensus byte windows, the functions that name a `node/src/consensus/*.rs` panic
location, and two lists of leads ([leads.tsv](leads.tsv)). It then adds every function whose callers are all in the set,
until nothing changes. Last, it checks every function in the image against the variant and field names of the consensus
types in [types.tsv](types.tsv), and every undecided row against the generic helpers in [generics.tsv](generics.tsv) and against the proved owners of the
RE-001 owner table and against the symbols that compiled consensus callers link ([linked.tsv](linked.tsv)).

| Class | Functions | Bytes | What the evidence shows |
| --- | ---: | ---: | --- |
| `registered` | 772 | 390,202 | compared window credited to consensus when the snapshot was written |
| `source-path` | 18 | 141,833 | names a consensus source file and no file of another l1, node or API module |
| `type-strings` | 1 | 10,812 | its `.rodata` operands start with at least 90% of the variant names, or of the field names, of a consensus type in [types.tsv](types.tsv) |
| `emulated-entry` | 0 | 0 | entry point that a committed consensus emulation packet executes over #115 bytes, listed in [emulated.tsv](emulated.tsv) and checked against that packet's `verify.py` constants and the FDE |
| `pool-literal` | 2 | 5,726 | a `caller-only` or `lead` row with a `.rodata` literal that no other function takes, whose nearest literals on both sides are taken only by rows of the first four classes |
| `inlined-into-other` | 2 | 32,736 | names consensus files and others, has more distinct panic Locations in the other first-party files, and no caller in the set |
| `caller-only` | 17 | 19,161 | every caller is in the set; no source path |
| `generic-instance` | 0 | 0 | as `caller-only` or `lead`, but calls a generic helper of another component listed in [generics.tsv](generics.tsv) |
| `std-inlined` | 2 | 8,811 | a `library-instance` row whose only non-first-party panic Locations are Rust sysroot paths (`/rustc/<commit>/library/`) and that calls at least 3 distinct registered first-party consensus windows |
| `library-instance` | 11 | 20,996 | as above, but names a library or vendored source file |
| `base-instance` | 3 | 3,437 | as above, but names a `base/src` file |
| `lead` | 0 | 0 | listed by address only; other callers or none |
| `ancestors-elsewhere` | 7 | 5,782 | a `lead` whose callers, walked up to 5 levels through unregistered functions without panic paths, all end at windows registered to other components or at functions naming only non-consensus first-party files (for example `node/src/gossip_rpc.rs`, `evm_rpc/src/method_router.rs`, `l1/src/spot_meta.rs`); no branch reaches a consensus row or a `node/src/consensus/` path, and no branch is cut by the depth limit |
| `callers-elsewhere` | 6 | 5,074 | a `lead` with at least one caller, no caller in the set, and every caller a window registered to another component or a dependency |
| `lead-library` | 0 | 0 | same, names a library source file |
| `other-source` | 9 | 83,392 | names a source file of another component |
| `owner-table` | 1 | 1,151 | as `caller-only` or `lead`, but the [RE-001 owner table](../RE-001-node115-function-owners/README.md) marks it proved for another owner |
| `linked-elsewhere` | 1 | 2,298 | as `caller-only` or `lead`, called from a registered consensus window whose packet links a symbol of another crate at that call site ([linked.tsv](linked.tsv)) |
| `decided-consensus` | 5 | 6,019 | a former `lead` or `lead-library` row settled for consensus in [decisions.tsv](decisions.tsv): every caller is a consensus row or another such row, apart from callers the row lists |
| `decided-elsewhere` | 14 | 26,793 | the same, settled for another owner: each listed direct caller is registered to another component or names a first-party file outside consensus |

- **Consensus by behaviour:** `emulated-entry`, 0 functions in this snapshot. `0x2e07a00` is a registered window since [RE-008-node115-c3926-try-vote](../RE-008-node115-c3926-try-vote/README.md) matched it. Before that the row was here: it (3,397 B, FDE end `0x2e08745`) is the vote
  path that [vote-time emulation](../RE-008-node115-vote-time-emulation/README.md) interprets from the #115 bytes
  (`VOTE, VOTE_END` in its `verify.py`): it reads the consensus state's earliest vote time and last-voted round and
  queues the signed vote, and both callers (`0x2e098e0`, `0x2e157c0`) are `source-path` rows naming
  `node/src/consensus/mempool.rs` ([offline.log](offline.log), report section). Inference: the row was
  `caller-only`; the emulation adds behaviour evidence that it is the consensus vote, not a generic helper.
- **Likely consensus:** `source-path`, 18 functions. An inlined helper also leaves its path in the caller, so one
  path is strong but not complete proof.
- **Consensus by type:** `type-strings`, 1 function (5 matched the type; all but `0x5a72eb0` have since been registered to consensus). [types.tsv](types.tsv) has one type so far, the consensus error
  enum with 46 variants and 19 field names (`QcNoQuorum`, `TcNoQuorum`, `VerifyTcSignature`, `Equivocation`, `BadHeartbeatAckDestination`,
  ...), as recovered by [RE-012 gossip error ownership](../RE-012-node115-gossip-error-ownership/README.md), which found it
  nested as the `Consensus` arm of the gossip error. Observation ([offline.log](offline.log)): `0x25fbb90`, `0x2e30d40`,
  `0x5a2c270` and `0x5a72eb0` each reference all 46 variant names. `0x5a758f0` references 13 variant names and
  all 19 field names (it serializes the struct variants). No other function references more than 5 of the 19
  field names or 4 of the variant names. `0x2e30d40` is reached through a vtable from `0x2e1b6b0`, which names
  `node/src/consensus/state.rs`. Inference: the five are Debug, serialize and decode bodies of that
  enum, and the enum is defined in the consensus module because its variants are consensus checks. This is not
  proof of the defining file. `0x5a2c270` is called only from node-runtime windows (the gossip error Debug), but
  its body is the consensus enum Debug, so it is counted as consensus code.
- **Not consensus, by generic helper:** `generic-instance`, 0 functions in this snapshot (12 in the 2026-12-19 one). Each of
  the 12 called `0x14c37f0`, the JSON line append with a timed flush, which is registered to foundation. All 12 are now
  registered windows of foundation (`node115-re008-*-report-*` and `node115-re012-paired-report-50e3dc0`), which agrees
  with the inference made for them. [generic_owners.py](generic_owners.py) now counts the helper's 96 callers as 89 foundation,
  4 transport and 3 storage ([offline.log](offline.log), live registry on 2026-12-23). With no row left in the
  class, the `generic helper withheld` control gives one `caller-only` row a call to the helper and checks that the
  rule moves that row and that withholding the helper list moves it back.
- **Consensus by inlined std code:** `std-inlined`, 2 functions, 8,811 bytes. `library-instance` fires on any non-first-party panic
  Location, and first-party bodies also carry them when they inline std code (`BTreeMap` index, `Once`). Observation
  ([offline.log](offline.log), std-inlined section): `0x2e13ea0` (FDE end `0x2e153c9`) names only `/rustc/<commit>/library/alloc/src/collections/btree/map.rs`
  and `library/std/src/sync/once.rs`, its 4 callers `0x2af77f0`, `0x2e098e0`, `0x2e112f0`, `0x2e157c0` are all in the set, and it calls 9 registered
  consensus windows, among them sign a block (`0x27863b0`), take a quorum certificate (`0x2e08750`), clone a quorum certificate
  (`0x2e153d0`, `0x2e30040`), clone a timeout certificate (`0x2e30150`) and the stakes history (`0x595e5c0`). Inference: it is
  consensus state code (the issue lists it as QC handling in `state.rs`), not a std generic instantiated for a consensus type; a
  std generic would call at most the closures it is given. No other `library-instance` row calls 3 or more such windows and has only
  sysroot Locations (next best: `0x5862980`, 3 callees, but a `futures-util` Location). Since the 2026-12-24 ~23:00 UTC snapshot
  the second row is `0x2e08b90` (3,394 B, FDE end `0x2e098d2`): its only caller is `0x2e098e0` (names `node/src/consensus/state.rs`),
  its non-sysroot Location is the first-party `base/src/l1_map/entry.rs` (an inlined L1Map entry), and it calls 3 registered consensus
  windows, `0x2786a20`, `0x2e08750` (take a quorum certificate) and `0x2e112f0` (timeout quorum handler, registered on main since the
  previous snapshot). Before that registration it had 2 such callees and stayed `library-instance`. The issue lists it with the state.rs
  bodies. Inference as for `0x2e13ea0`; the rule, not a body comparison, places it.
- **Not consensus:** `other-source` belongs to the named file. `library-instance` and `base-instance` are generic
  code compiled for a consensus type; they belong to the defining crate.
  `lead-library` is probably library code too, with weaker evidence.
- **Not consensus, by owner table:** `owner-table`, 1 function, 1,151 bytes in this snapshot (3 in an earlier one). RE-001 marks all of them proved
  `sysroot:core` by rule `drop-slot`, the first slot of a vtable ([offline.log](offline.log)).
  This follows RE-001's convention that drop glue belongs to `core::ptr::drop_in_place`; it is a convention, not proof that
  the dropped type is not a consensus type.
- **Not consensus, by inlining direction:** `inlined-into-other`, `0x2af0660` and `0x2cbbbe0` (32,736 bytes). They name 10 and 11
  distinct `node/src/startup.rs` Locations against 6 of `node/src/consensus/server.rs` ([offline.log](offline.log)), and each one's only caller (`0x2aeaef0`, `0x2cb6500`)
  is outside the set; `0x2cb6500` names `node/src/hl_node.rs`. Inference: they are startup async bodies with the consensus
  server constructor inlined, so they belong to the startup file's owner. Functions reached only through them are no
  longer in the set.
- **Consensus by string pool:** `pool-literal`, 2 functions, 5,726 bytes. Observation: `0x2e20050` (2,734 B, callers
  `0x2e07a00`, `0x2e13ea0`, `0x2e157c0`) alone takes the literal `Making request` at `0x6172d5`, between `Pruned rpc request
  throttle` (`0x2e098e0`, source-path) and `add_tx` (`0x2e1a120`, source-path), inside the mempool and state log strings.
  `0x5a7c7d0` (2,992 B, callers the two `inlined-into-other` rows) alone takes `external_tx_forwarder` at `0x93b71a`,
  between `send_to_destination` (`0x5a7c4d0`, registered) and `tx_hash_to_seq_num insert` (`0x5a7d380`, source-path)
  ([offline.log](offline.log), report section). Inference: rustc emits a crate's literals per codegen unit and the
  linker keeps that order, so a literal inside a run of consensus-only literals was written in consensus code. The rule
  runs last, after the generic, library, base and owner-table exclusions, so a generic helper instance does not reach it.
  Unknown: a generic instance of another crate codegen'd in a consensus unit would also place its literals there; neither
  row names a library or base file, and neither calls a helper in [generics.tsv](generics.tsv).
- **Not consensus, by callers:** `callers-elsewhere`, 6 functions, 5,074 bytes in this snapshot (19 in an earlier one). These came in only as address leads (nearest
  compared neighbour), name no consensus file, and every caller is registered outside consensus. The registered owners of the
  callers are listed in [offline.log](offline.log). Inference: code called only from other components belongs to them or to the
  dependency; this does not say which.
- **Not consensus, by linked symbol:** `linked-elsewhere`, 1 function, 2,298 bytes in this snapshot (4 in an earlier one). Each row of [linked.tsv](linked.tsv) is a
  call site inside a registered consensus window. The window's packet built that caller from source, and its committed
  `offline.log` has a linked-call line naming the callee symbol at that site: three `drop_in_place` bodies of
  `net_utils::tcp` futures and clients (`0x5954270`, `0x5b26c40`, `0x5b270c0`; callers 0x5958ef0 and 0x5b279e0, the RPC request future drops) and
  `<Vec<T> as SpecFromIter>::from_iter` (`0x5b9fda0`, 2,298 B, caller 0x4d54540, consensus row ordering).
  `inventory.linked()` checks each row against the image: the rel32 at the site lands on the row's start, the site lies
  inside the FDE of a `registered` row, the log line is present verbatim, and `<crate>/src/` occurs in node 115
  (`net_utils/src/` from panic paths; `alloc/src/` from the std paths). Observation, [offline.log](offline.log) report section:
  call bytes and symbols per row. Negative case: `0x57e22a0`, which the forward-push probe links as
  `drop_in_place<messages::Message>`, is rejected because `messages` is a probe crate name with no `messages/src/` path in node 115.
  Inference: the body is code of the named crate, compiled for a consensus caller; `owner` in linked.tsv names the
  crate's registry owner (`net_utils` windows are registered to transport; std generics carry the `rust-alloc`
  dependency tag). Five other rows of linked.tsv (all `net_utils` drops) were registered by other workers after the scan: one to transport,
  two as `rust-alloc` and two as `rust-core` drop glue; either way not consensus. The probes' callee bodies are the same size but not byte-equal
  (RE-008-i3926-rpc-request-5958ef0 README), so the symbol is the probe's name for the body, not a matched identity.
- **ancestors-elsewhere** (inference): the caller graph above these rows reaches only other components' code, so they are
  not counted for consensus. It is not a proved owner either; each row keeps its own address in leads.tsv and is not registered.
- **Decided leads:** no `lead` or `lead-library` row is left. [decisions.tsv](decisions.tsv) settles the last 19 by their direct callers,
  and `inventory.decided()` checks each row against the image and the snapshot. Consensus: the recursive JSON
  abbreviation of logged messages (`0x4ec7b10` with its branches `0x543d7a0` and `0x5961e40`) and the execution-state projection
  `0x2af6580` with its signer set `0x4dff980`. The projection also has one node-runtime caller, `0x2cbfd10`; it is credited to
  consensus because it builds what `node/src/consensus/execution_state.rs` publishes. This owner is an inference.
  Elsewhere: 14 rows, among them the signer accessor `0x5b2aa70`, which `hl_node.rs` and `firewall_ips.rs` call too.
- **Provisional:** `caller-only`, 17 functions (16 counted, section "Total"). [Component ownership](../RE-001-node115-fde-component-ownership/README.md)
  found one calling component right in only 168 of 1,677 cases. A `caller-only` row is therefore an inference, not a
  proved owner: total.py counts only those whose callers are all counted rows, and that part of the total (16 rows, 16,787 B)
  stays provisional until each body is compared or given its dependency tag.
- `registered` is credit, not proof of owner. [Owner corrections](../RE-008-node115-consensus-owner-corrections/README.md)
  moved 177 such windows out on the same day. Between the first snapshot (1,481 functions) and this one, the registry moved windows in and out of
  consensus and registered many set members elsewhere, which removes them from the set.

## Limits

- A function reached only through a register or a table this scan does not see has no caller here. Tables are
  tied to the code that takes an address at most 0x200 bytes before the slot.
- Branch targets are matched by byte pattern against function starts, not by disassembly.
- The class depends on the registry at snapshot time ([registered.tsv](registered.tsv), [frontier.tsv](frontier.tsv)). The check
  reports later registrations and does not fail on them.

## Check

```sh
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/inventory.py --self-test
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/inventory.py --std-rows   # std-inlined evidence
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/inventory.py --write   # new snapshot
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/generic_owners.py   # live registry owners
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/report.py   # per-row evidence of five classes
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/total.py   # total_function_windows (--write: summary.json)
python3 -B tools/run_tests.py --only test_consensus_owned_inventory_115.py
```

Needs numpy. Every altered input in `controls()` changes the result: a dropped window, a window registered elsewhere, an
added outside caller, a withheld generic helper, a withheld variant-name list, a consensus caller of an inlined row, an
unregistered lead caller, a consensus caller added to an `ancestors-elsewhere` row, a withheld owner table, a withheld emulation list, a withheld linked-symbol table, withheld decisions, withheld pool literals, and a `std-inlined` row cut to 2 consensus callees (it must leave the class). Output: [offline.log](offline.log).

## Total

[total.py](total.py) turns the snapshot into the count that `research/progress.json` records as
`total_function_windows` (same rule as the node-runtime inventory's private callees). Counted: the seven backed classes of
inventory.tsv, plus every `caller-only` row whose callers are all counted, repeated until nothing is added. A
`caller-only` row stays out when one caller is a `library-instance` or `base-instance` row (1 row, 2,374 B).
Compared means a relocation-qualified window of the same extent in `research/catalogue/byte-coverage.json`.

| Part | Functions | Bytes | Compared | Raw-equal |
| --- | ---: | ---: | ---: | ---: |
| `registered` | 772 | 390,202 | 771 | 181 |
| `source-path` | 18 | 141,833 | 0 | 0 |
| `type-strings`, `emulated-entry`, `pool-literal` | 3 | 16,538 | 0 | 0 |
| `std-inlined` | 2 | 8,811 | 0 | 0 |
| `decided-consensus` | 5 | 6,019 | 0 | 0 |
| `private-callee` (caller-only, all callers counted) | 16 | 16,787 | 0 | 0 |
| **Counted** | **816** | **580,190** | **771** | **181** |
| not counted: `decided-elsewhere`, `ancestors-elsewhere`, `callers-elsewhere`, `other-source`, `inlined-into-other`, library/base instances, `owner-table`, `linked-elsewhere`, 1 `caller-only` | 55 | 184,033 | | |

Previous snapshots: 2026-12-24 ~23:00 UTC 803 counted (565,848 B), 740 compared (180 raw-equal); 2026-12-24 ~12:20 UTC 804 counted (563,175 B), 725 compared (180 raw-equal); 2026-12-23 ~16:40 UTC 795 counted (553,309 B), 715 compared (180 raw-equal); ~13:50 UTC 795 counted (548,375 B), 715 compared, before `std-inlined` (0x2e13ea0 then sat in `library-instance`); ~11:00 UTC 803 counted, 716 compared; ~12:10 UTC 801 counted, 719 compared (180 raw-equal). Since
then 6 windows left consensus by owner corrections (RetiredSigner x3 and EpochValues x2 to staking, UserUsd to l1-shared,
[owner corrections](../RE-008-node115-consensus-owner-corrections/README.md)), and other lanes registered or moved rows of the
set. The 771 compared windows: 181 raw-equal, 590 equal outside relocation fields. One registered window has no
comparison of the same extent (`0x25fbb90`). [summary.json](summary.json) holds the per-class figures. No undecided
lead is left, so the count changes only when a provisional row gets another owner or when windows move. `total.py` exits non-zero when the function or byte counts differ from
summary.json. Its control adds a caller from outside the set to one private callee, and the rule must then drop that row.

## Next

45 counted functions are not compared yet (200,634 B): the counted rows without a relocation-qualified window.
`python3 -B report.py` and the tables list them. Rerun `inventory.py --write` and then `total.py --write` after a match lands, and
copy the totals into `research/progress.json`.
