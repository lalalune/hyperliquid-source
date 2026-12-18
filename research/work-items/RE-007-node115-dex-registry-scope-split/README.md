# RE-007 #3920 · Split of the 69 registry-only callees of the dex-registry scope

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [scope closure](../RE-007-node115-dex-registry-scope-closure/README.md) bounded `total_function_windows`
at 583..652. The upper bound counted 69 unregistered functions that only registry code calls. This packet
sorts those 69 by what their bodies hold. It **narrows** the bound to **590..592**. It compares no bodies,
registers no window, and does not set `total_function_windows` or any gate.

## Method (`verify.py`, pinned in [split.json](split.json))

For each row: the panic `Location` files its body loads (ledger `scan`), mapped to a component with
`research/components.json` or to a crate by its `z_vendor/<crate>` or `library/<crate>` path; registry
field names (`names_in` of the decode9 attribution, carried in `scope.json`); the name a three-instruction
serde newtype shim passes (`lea rdx; mov ecx, n; jmp`); and the functions anywhere in the ELF with the same
length and the same bytes once rip-relative and rel32 call/jump fields are zeroed (`copies`).

Rules, in order: a reviewed row (table `REVIEWED`, five rows) keeps its class; a shim naming a registry
type is `registry`; a `l1/dex_registry` Location makes `registry-location`; another first-party
Location makes `other`; anything else is `dependency`.

## Observations

| Class | Functions | Bytes |
| --- | ---: | ---: |
| registry | 7 | 8,426 |
| registry-location | 1 | 971 |
| undecided | 1 | 2,468 |
| other (assets 2, foundation 1) | 3 | 3,596 |
| dependency | 57 | 43,625 |

- `registry`: `0x2bc3310`, `0x449fd20`, `0x549e040` (17 B each) pass the 12-byte name `Hip3Deployer`.
  Their shape has 12 members; the other 9 pass other names (`BookOrderKey`, `ReserveIndex`, `PxEmaTracker`, ...).
  `0x1865570`, `0x2fec920`, `0x48398b0` are `MainOrHip3` readers (RE-001 owners: proved, own-type, reviewed).
  `0x3c48b40` (1,746 B) holds the field name `deployer` and deploy-check messages (deployer trading fee
  share, existing perp asset name, szDecimals, token full name length); its only callers are the three
  registry request-forward windows. The token-name message could belong to spot deploy.
- `registry-location`: `0x2a88650` (971 B) loads `l1/dex_registry/clearinghouses.rs` and `l1/qtys/impl_ntl.rs`.
  It is the tail-call target of registry window `0x2a88a20`
  ([pdi dispatch](../RE-007-node115-dex-registry-pdi-dispatch/README.md)). The registry Location may come from an
  inlined `Clearinghouses::get`, so it does not prove ownership.
- `undecided`: `0x44ad030` (2,468 B) loads only std `once.rs`; its callers are the parked tag-52 vault lookup
  group `0x2bef4a0`/`0x54cb650`/`0x54cb960`; RE-001 owners lists it in the vaults inventory.
- `other`: `0x4477d00` (2,407 B, `l1/perp_meta.rs`) and `0x4202c80` (892 B, `perp_meta.rs` and `base` l1_map)
  go to assets; `0x3f17df0` (297 B, `base/src/l1_map/entry.rs` only) is a foundation `L1Map` generic.
- `dependency`: 26 rows load only library Locations (serde_json, rmp-serde, serde_core, alloc, core);
  31 load no Location and no registry name. The callee labels of the latter are rmp `Compound`
  field writers, `Vec::from_iter`, `drop_in_place`, btree iteration and one `slice::Iter::any`
  (`0x3d2a6b0`, 0x158-byte rows, name compare).

## Inference

- `total_function_windows` = 574 owned + 1 operation + 8 codecs + 7 registry = **590** if the
  registry-location and undecided rows go elsewhere, **592** if both are registry. These counts track the
  pinned closure; windows registered since then (scope closure `verify.py` reports them) change the owned term.
- The 57 dependency rows belong under a `dependency` tag when registered, not as first-party registry credit.

## Limits

- The `dependency` rule is a narrowing rule, not a compiled proof: a generic instance with an inlined
  first-party closure and no panic path (such as `0x3d2a6b0`) is counted as dependency.
- `REVIEWED` decisions rest on cited evidence in other packets (RE-001 owners) and on strings; they are
  judgements, listed with their reason in `split.json`.
- Every number above is in [offline.log](offline.log).
