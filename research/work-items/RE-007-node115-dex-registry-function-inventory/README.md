# RE-007 #3920 · dex-registry function inventory and `total_function_windows` bound

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This review starts from `e3edefce1c4c358558bbd57f8004fef67896fe69` and applies the
[four ownership corrections](../RE-007-i3920-ownership-decisions/README.md).

This packet decides **every** candidate function of the registry by fixed rules and **narrows**
`total_function_windows` to exactly **622** (no undecided row left). It compares no bodies, registers no window, and does not
set `total_function_windows` or any gate in `research/progress.json`.

## Why a new inventory

The [scope closure](../RE-007-node115-dex-registry-scope-closure/README.md) and its
[split](../RE-007-node115-dex-registry-scope-split/README.md) followed callees of registered windows only.
That misses two kinds of rows:

- own-type rows reached from non-registry callers: `0x4042ae0` (8,695 B), the JSON decoder of
  `trackers::PerpDex` (fields books, funding_tracker, twap_tracker, perp_to_annotation), is `proved own-type`
  in [RE-001 owners](../RE-001-node115-function-owners/) and was in no earlier registry list;
- open copies of registered registry windows. `0x4207750` and `0x4d72a90` write the same five one-byte
  JSON keys `m n r k c` as the registered writer `0x2751a50`; the split had called them generic
  (`dependency`) because their only panic Locations are serde_json's.

The split's `dependency` rule also missed names reached through data: `0x2bc44a0` (variant table
Na/UserDisabled), `0x2751a50` (inlined keys) and `0x44be0a0` (strings) were later registered as
first-party registry with that evidence.

## Method (`verify.py`, output pinned in [inventory.json](inventory.json))

Candidates (1,263): RE-001 owners rows owned by `dex-registry` (`proved` and `lead`), the scope-closure callee
rows, every registered `dex-registry` window, and every open function with the same length and the same
bytes as a registered first-party registry window once rip-relative and rel32 call/jump fields are zeroed,
whose registry names and whose string bytes behind each rip-relative `lea` (as many as the length loaded
next) are also equal.

Rules, in order:

1. a registered window keeps its registered component;
2. an RE-001 `proved` own-type row of `dex-registry` is registry;
3. this packet's REVIEWED table: the two read precompiles `0x38e06a0`/`0x38e2e10` go to `evm` (table `0x646e4e0`, state-index ledger),
   `0x4102fb0` goes to `exchange` and `0x44ad030` to `vaults` (below);
4. a reviewed scope-split row keeps its class (`0x3c48b40` registry);
5. an open copy (above) of a first-party registry window is registry;
6. a scope-split row with another component's Location or a generic body keeps that class;
7. otherwise the owner follows the direct callers, iterated to a fixpoint over open candidates: registry only
   when every caller is registry and the body holds a registry or foundation Location or a registry name
   (none: dependency; another component's Location: that component); any caller in another first-party
   component gives that component; callers that are only unknown, undecided, sysroot, crate or dependency
   leave the row undecided;
8. a row still undecided is decided by the first first-party owners found by walking up at most four levels
   of generic callers (sysroot, crate or dependency): the code that instantiated the generic. Only registry
   owners above it: registry, or dependency when the body has no first-party Location and no registry name.

## Observations

| Decision | Functions | Bytes |
| --- | ---: | ---: |
| registered `dex-registry` first-party | 621 | 764,919 |
| registered `dex-registry` dependency | 147 | 78,522 |
| registered under another component (21 classes in the log) | 330 | 326,511 |
| open, registry | 1 | 2,681 |
| open, other components (callers or body) | 153 | 653,856 |
| open, dependency | 11 | 17,077 |
| open, undecided | 0 | 0 |

The one unregistered registry row covers 2,681 bytes.

Rerun of 2026-12-25 on main `10aff042f7` (#3929): 622, was 584. The declared total had fallen below the number of
registered windows. 41 functions join, all registered by other packets after the previous pin: `0x1f3dfb0`,
`0x231d880`, `0x2824070`, `0x2a88af0`, `0x2a88c90`, `0x2b94dd0`, `0x2bfa920`, `0x2c2cf50`, `0x2c2d6f0`, `0x2c2f930`,
`0x4061e10`, `0x4440630`, `0x5469f60`, `0x556a2a0`, `0x556ab20`, `0x556b3a0`, `0x556bc00`, `0x556f580`, `0x556fdf0`,
`0x55806e0`, `0x5588d90`, `0x5588f30`, `0x55890d0`, `0x5589510`, `0x558bb80`, `0x558c4f0`, `0x558cc90`, `0x558d4c0`,
`0x558e680`, `0x558ee20`, `0x558f9e0`, `0x558fe10`, `0x5590380`, `0x5591200`, `0x5591630`, `0x5591ce0`, `0x5592650`,
`0x5593810`, `0x59d1a70`, `0x5aeb8e0`, `0x5aebac0`. 3 leave, now registered to another component or no longer a
candidate: `0x14bcbe0`, `0x3d4f010`, `0x46aefe0`. The catalogue compares 620 of the 622: 146 raw-equal and 474 equal
only outside relocation fields. Without match credit: `0x2703230` and the open `0x4469de0`. No owner was changed here;
the registered owner is taken as it stands.

The pin before that had 583 registered first-party rows, like the one before it. Four additions
and four removals account for the unchanged count. The tag-52 wrappers
`0x2bef4a0`, `0x54cb650` and `0x54cb960` modify vaults. The 25-byte
`0x543c4f0` is the Rust core formatter for `ParseBoolError`. The incoming
copy at `0x2775db0` passed its comparison. Registration alone gives no
match credit to the two filtered key collectors at `0x22b2120` and
`0x5aca0f0` (61 fixed-byte differences each) or the differently sized
fold at `0x2703230`. That leaves 146 raw and 434 relocation-only
comparisons of 584 first-party functions in this snapshot.

| Function | Bytes | Rule |
| --- | ---: | --- |
| `0x4469de0` | 2,681 | indirect-slot operation (`SLOT_OPS`): perp DEX creation |

The freeze-height checks `0x2bee670` and `0x54c9a90` (235 B each) moved to `bridge`, the owner of their identical source function `0x54c9b80` (see [RE-011-i3917-freeze-height-10e8](../RE-011-i3917-freeze-height-10e8/README.md)), and leave the candidate set. The two byte copies `0x55883a0`/`0x5588670` of `0x2a88380` are registered as `action-dispatch` differing-callee copies (`node115-dcopy-*`) and leave it too.

The six `{d, kto}` / `{m, n, r, k, c}` writers labelled PerpDexKeyTracker (`0x4208480`, `0x4207ed0`, `0x4207c20`, `0x4d73520`, `0x2752560` and its nested record `0x2751a50`) moved to `risk`: each `{d, kto}` writer has one direct caller, a ReferenceOracle writer (keys ktm, utl, roc): `0x366fbf0`, `0x366ff50` (registered risk), `0x3670400`, `0x509f910`, `0x25ab440` (unregistered, same ktm/utl/roc literals); risk already holds the same record's writer `0x4d737d0` (RE-007-node115-reference-oracle-config-change-rmp). `0x448cad0` and `0x469e2e0` were registered by parts; `0x366f170` and `0x5aed270` are new dex-registry registrations.

**Indirect-slot operations.** [RE-007-i3920-dex-ownership-review](../RE-007-i3920-dex-ownership-review/README.md) found four registry operations that this inventory missed because they have no direct caller: `0x4469de0` (called through slot `0x64e7c28`), `0x45294a0` (slot `0x64e7c50`), `0x448cad0` (slot `0x64e7c68`) and `0x469e2e0` (direct call from `0x448cad0` at `0x448cb46`). `verify.py` now carries them in `SLOT_OPS` and `check_slot_ops()` re-decodes, in #115, every cited call site (`call qword ptr [rip+slot]` resolving to the cited slot) and every cited string load (a rip-relative `movups` whose 16 source bytes are `too many perp DE`, `Collateral asset`, `duplicate perp D`, `reserve deployme`, `no reserve deplo`, `duplicate sub-de`, `cannot set deplo`, `too many sub-dep`). Inference: these are DEX registry operations. Not checked here: the slot to destination binding, which is that packet's relocation reading. That review left `0x448cd50`, `0x44d9510` and `0x447edf0` unassigned. Later registrations place `0x448cd50` in the DEX registry and `0x44d9510` in risk.

`0x1e14ba0` (8,281 B, own-type `MainOrHip3`), `0x3c48b40` (1,746 B, deploy checks) and the slot operation `0x45294a0` (260 B) were registered after the previous pin and now count as registered.

Three set_special_price windows (`0x2767d10`, `0x53811a0`, `0x5381550`; open `action-dispatch` by callers at the previous pin) were registered under `dex-registry` by RE-007 #3920 (8a0c3def86) and now count as registered; their owner follows that registration, not this packet.

`0x23e6390` (477 B, copy of `0x38cca40`) was registered by [RE-007-node115-dex-book-ctor-match](../RE-007-node115-dex-book-ctor-match/README.md) after the previous pin and now counts as registered.

`0x4042ae0` (8,695 B, own-type `PerpDex`) was registered after the previous pin and now counts as registered.

`0x44ad030` (2,468 B, the last undecided row) is decided `vaults` by the REVIEWED table: the vaults packets
RE-001-node115-vaults-behavior-gates and RE-001-i3925-vaults-modify-unwind bind `0x44ad030..0x44ad9d4` to
`Vault::modify` (`src/vaults/src/modify.rs`, called through slot `0x64e7998`). Its only body Location is std
`once.rs`; this decision rests on those packets, not on a Location here.

`0x4102fb0` (5,888 B, JSON decoder of `struct DeployerState`) is decided `exchange` by the REVIEWED table:
[RE-007-node115-dex-registry-deployerstate-owner](../RE-007-node115-dex-registry-deployerstate-owner/README.md)
shows that its map key enum lists the five outcome sub-deployer actions. The same packet moves the three
`Visitor::expecting(struct DeployerState)` windows from `dex-registry` and the decoder `0x1ecec00` from `assets`
to `exchange`, so they no longer count in the registered term.

The six open copies found at the first pin (`0x4207750`/`0x4d72a90` of `0x2751a50`, keys m n r k c;
`0x2750eb0`/`0x433d0c0` of `0x5360d60`; `0x2751270`/`0x433d220` of `0x5360a20`) were registered by the copy
job before this pin and now count as registered.

Rule 8 decided nine rows (all in the log). The 455-byte group `0x294c250`/`0x543f7c0`/`0x54413e0` and `0x556df00` are closures run
by `alloc`/`indexmap` generics that `action-dispatch` and `action-wire` code instantiates; `0x2ec5f70` and
`0x2d1c6e0` are generic bodies under registry code (dependency).

Changes against the split: `0x2a88650` (registry-location there) goes to `assets`: its body holds the
`l1/qtys/impl_ntl.rs` Location besides the inlined `clearinghouses.rs` one. `0x4477d00` and `0x4202c80` stay
with `assets` by their `perp_meta.rs` Locations although their callers are registry windows.

The two `MainOrHip3` readers at `0x1c31270` and `0x4ae7bd0` now have one
registration each. The same 12,322 unlinked bytes are compared at each address.
Each has 11,647 raw-equal bytes, 11,622 equal outside the 175 emitted RELA
fields, and its own checked target bindings. They move from the open count
to the registered count without changing the denominator. The
[reader replay](../RE-007-i3920-main-hip3-twins/README.md) includes both
direct helper graphs and the failed forwarding variant. The [exception
record replay](../RE-007-i3920-unwind-completion/README.md) counts these
two addresses separately from its older ownership snapshot.

This snapshot also includes the two L1 map key lookups at `0x22b2750` and
`0x5acab10` and the four saturating folds at `0x294ab40`, `0x294b500`,
`0x543d4c0` and `0x543d630`. The asset-name collector at `0x2eeb760`
moved to the dependency count. These changes add five first-party
functions to the prior bound of 579.

## Inference

`total_function_windows` = 621 registered + 1 open registry = **622**. The order admission check copy `0x5aed270` left the owned term when its `order-admission-b99` shard was withdrawn (518111eda0); it is registered under `orderbook` (neighbour-layout-variants). The differing-callee copy `0x53638e0` of `0x4da9790` went to `exchange` in the hourly copy rerun (2b60f1443a): its only caller `0x4d7bba1` lies in the exchange outcome deployer writer `0x4d7b9d0`. The nine MedianStreamTracker readers (0x18cee20 0x19ada30 0x30f0ee0 0x4b68980 0x4c17d60 0x40d4800 0x186ce80 0x48414c0 to foundation, 0x334d170 to exchange) left it on 2026-12-24: each direct caller lies in a registered window of that component (see RE-002-node115-config-median-user-state-readers). It was 645 before
[RE-007-node115-dex-registry-outcome-owners](../RE-007-node115-dex-registry-outcome-owners/README.md) moved 83
first-party outcome windows (and [RE-007-node115-dex-registry-subdeployer-owners](../RE-007-node115-dex-registry-subdeployer-owners/README.md) 17 sub-deployer serializers) to `exchange`, `action-wire` and `info-api` (the last 2, `0x2f17210` and `0x2f173b0`, by
its rule R reference chains to `info_server/src/abci_state_info_handler.rs`). The owned term grows when parts register the open rows; copies
(`xcopy`/`dcopy`) move from `open, registry` to `registered` without changing the total.

## Limits

- Rules 7 and 8 decide by direct callers (direct `call`/`jmp` and GOT calls); vtable and function-pointer uses
  are not followed. Rule 8 credits a closure to the code that instantiated the generic around it. A registry helper called from other components' code is given to those components.
- Location-to-component mapping uses `research/components.json`; a Location can come from inlining, so a
  foreign Location (rules 6, 7) is evidence, not proof.
- RE-001 owners is the Dec-18 table in the repository; `lead` rows are only candidates here, never decisions.
- 240 rows that RE-001 leads to `dex-registry` are registered under other components; this packet does not
  re-own registered windows, it only counts them.
- `verify.py` reports decisions that changed since pinning (`DRIFT`) and still exits 0, because parts keep
  registering open rows; it fails only on a different target.
- Every number above is in [offline.log](offline.log).
