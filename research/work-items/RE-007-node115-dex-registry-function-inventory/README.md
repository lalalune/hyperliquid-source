# RE-007 #3920 · dex-registry function inventory and `total_function_windows` bound

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Pinned against main `fc455d12b6` (plus this commit).

This packet decides **every** candidate function of the registry by fixed rules and **narrows**
`total_function_windows` to exactly **585** (no undecided row left). It compares no bodies, registers no window, and does not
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

Candidates (1,216): RE-001 owners rows owned by `dex-registry` (`proved` and `lead`), the scope-closure callee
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
| registered `dex-registry` first-party | 581 | 694,828 |
| registered `dex-registry` dependency | 134 | 72,871 |
| registered under another component (18 classes in the log) | 264 | 247,038 |
| open, registry | 4 | 34,671 |
| open, other components (callers or body) | 253 | 784,434 |
| open, dependency | 16 | 22,482 |
| open, undecided | 0 | 0 |

Open registry rows (4, 34,671 B):

| Function | Bytes | Rule |
| --- | ---: | --- |
| `0x1c31270`, `0x4ae7bd0` | 12,322 each | own-type `MainOrHip3` (RE-001 proved, reviewed) |
| `0x1e14ba0` | 8,281 | own-type `MainOrHip3` |
| `0x3c48b40` | 1,746 | deploy checks (scope split, reviewed) |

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

## Inference

`total_function_windows` = 581 registered + 4 open registry = **585**. It was 645 before
[RE-007-node115-dex-registry-outcome-owners](../RE-007-node115-dex-registry-outcome-owners/README.md) moved 83
first-party outcome windows (and [RE-007-node115-dex-registry-subdeployer-owners](../RE-007-node115-dex-registry-subdeployer-owners/README.md) 17 sub-deployer serializers) to `exchange`, `action-wire` and `info-api` (the last 2, `0x2f17210` and `0x2f173b0`, by
its rule R reference chains to `info_server/src/abci_state_info_handler.rs`). The owned term grows when parts register the open rows; copies
(`xcopy`/`dcopy`) move from `open, registry` to `registered` without changing the total.

## Limits

- The three callers of `0x44ad030` (`0x2bef4a0`, `0x54cb650`, `0x54cb960`, 777 B each) are registered `dex-registry` as "tag 52 vault lookup and first clearinghouse dispatch". Whether they are vaults code is not decided here; they count in the registered term.
- Rules 7 and 8 decide by direct callers (direct `call`/`jmp` and GOT calls); vtable and function-pointer uses
  are not followed. Rule 8 credits a closure to the code that instantiated the generic around it. A registry helper called from other components' code is given to those components.
- Location-to-component mapping uses `research/components.json`; a Location can come from inlining, so a
  foreign Location (rules 6, 7) is evidence, not proof.
- RE-001 owners is the Dec-18 table in the repository; `lead` rows are only candidates here, never decisions.
- 117 rows that RE-001 leads to `dex-registry` are registered under other components; this packet does not
  re-own registered windows, it only counts them.
- `verify.py` reports decisions that changed since pinning (`DRIFT`) and still exits 0, because parts keep
  registering open rows; it fails only on a different target.
- Every number above is in [offline.log](offline.log).
