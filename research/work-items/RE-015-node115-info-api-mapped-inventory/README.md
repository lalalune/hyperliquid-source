# RE-015 Node #115 Unified `info-api` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `info-api` (`info_server/*`, Issue #3921)
- **Claim status:** Direct static observation for all `.eh_frame` FDE extents, `.data.rel.ro` `Location` structs, `InfoRequest` wire variants, `.rodata` literals, instruction anchors, `.rodata` jump tables, and static `E8` call edges. Supports the `info-api` `mapped` gate and records `total_function_windows_for_identity` = **735** FDEs (owned set plus callee-only and reviewed vtable-slot FDEs, see below). The denominator is a dated static count, not an identity claim.

## Purpose (Closes Dec 11 `review.json` `mapped` Gap)

The December 11 review rated `info-api` `mapped` only `partially_supported` because `RE-015-node115-info-api-closure` (131 FDEs) was anchored solely on panic `Location` records, omitting non-panicking `info_server` functions (serde response serializers, boxed/inlined async query futures, and HTTP router/handler glue).

This packet unifies all binary-backed `info-api` inventories directly against raw `artifacts/node/115/hl-node` (zero dependency on `work/index/`) and cleanly separates sibling-owned FDEs into `registered_elsewhere` with zero ownership inflation:

1. **Legacy panic-`Location` closure (`RE-015-node115-info-api-closure`):** 7/7 `info_server/src/*.rs` files, 43/43 `.data.rel.ro` `Location` structs verified via `.rela.dyn`, 131 Location-referencing FDEs, 55/55 `InfoRequest` wire variants at `0x643a9e0`, 14 `.rodata` literals, and 4 instruction anchors.
2. **All live registered `info-api` byte-windows:** 481/481 windows (`202,104 B`, 0 extent mismatches against `.eh_frame`).
3. **Request dispatcher future (`RE-015-node115-info-api-dispatcher-map`):** 79 FDEs covering `0x29738e0` (55-arm poll, 15,481 B), `0x29ebca0` (56-state drop, 227 B), all 53 vtable poll/drop pairs, and jump tables `0x5fff80`/`0x600060`/`0x600a70`.
4. **Per-variant ABCI query chain (`RE-015-node115-info-api-query-map`):** 184 outer/inner boxed poll, locked wrapper, and timed closure FDEs plus 21 state-pointer reader FDEs across the 55 request arms.
5. **Master `InfoResponse::serialize` dispatch & response serializers:** `0x2f00c30` (`3,209 B`), its 55-entry jump table at `0x642598`, all 53 distinct `serde_json` wrapper FDEs (`0x2ef*`), and 53 inner struct/enum serializer FDEs (`0x2ea*`..`0x2f1*`).
6. **HTTP `/info` router/handler & crate citations:** `0x2e3ed10` (`10,179 B`, `handle_request_rate_limiter`, `user_ip`, `"/info"`, `"Web /info"`), 80 `src/`-cited FDEs across all 4 `implementation_paths` + 3 path-dependency crates (`node115-replica-response-json`, `node115-json-string-scanner`, `node115-json-error-position`), and 40 strictly `info-api`-bracketed residual `.eh_frame` FDEs.

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Legacy closure Location FDEs (`RE-015-node115-info-api-closure`), less 2 moved by owner decision | 129 |
| Live registered `info-api` byte-windows (`0` extent mismatches) | 627 (`328,554 B`) |
| Dispatcher-map FDEs (`0x29738e0`, `0x29ebca0`, 53 vtables) | 79 |
| Query-chain FDEs (outer/inner polls, locked wrappers, timed closures) | 184 |
| State-pointer reader FDEs | 21 |
| `InfoResponse::serialize` wrapper / inner serializer FDEs (`0x2f00c30`, 55 jt entries) | 53 / 53 |
| `src/`-cited FDEs across 7 crate paths, reached by a direct or GOT call from the info-api set | 136 (5 more cited but unreached, excluded) |
| Strictly `info-api`-bracketed residual `.eh_frame` FDEs, reached by a direct call from the info-api set | 13 (10 more bracketed but unreached, excluded) |
| **Unified `info-api`-owned `.eh_frame` FDEs** | **706 (`489,252 B`)** |
| Owned non-panicking FDEs (outside the closure panic-Location FDEs) | 577 |
| Sibling-owned FDEs cleanly excluded (`registered_elsewhere`) | 86 (`123,522 B`) |
| Callee-only FDEs (unregistered, every direct/GOT caller in the owned set) | 25 (`24,376 B`; one foundation pass-through hop allowed, see below) |
| Vtable-slot FDEs (unregistered, reviewed `VTABLE_SLOTS` table, see Vtable check) | 4 (`2,296 B`) |
| **Identity scope `total_function_windows_for_identity`** | **735 (`515,924 B`)** |
| Total inventory rows (`inventory.tsv`) | 821 |
| Verified `.data.rel.ro` Locations / `InfoRequest` variants | 43/43 / 55/55 |
| Verified `.rodata` literals / `.text` instruction anchors | 14/14 / 4/4 |
| Verified `.rodata` jump tables (`0x5f45d0`, `0x5fff80`, `0x600060`, `0x600a70`, `0x642598`) | 5/5 (277 entries) |
| Static `E8` call edges internal to owned set | 327 |
| Distinct uncompared outbound `E8` callees | 46 |

`registered_elsewhere` partition (`86` FDEs, excluded from `info-api` ownership): `foundation: 68`, `dex-registry: 6`, `exchange: 4`, `fees: 3`, `risk: 3`, `assets: 1`, `staking: 1`.

## Registration changes on 17 December

Replay at `64564708bab3fe3c5bb8cc6cc329f8e61086ec6f` rejected the earlier inventory because it omitted three registered copies. The new extents begin at `0x21d8cf0` (114 bytes), `0x2abfc90` (135 bytes) and `0x2ca3ab0` (135 bytes). The 365-byte response serializer at `0x2eb1d90` now belongs to `foundation`. The response chain still reaches it. Two new foundation rows and three new API registrations yield a net increase of four inventory rows because the serializer changed ownership.

The prior records at `130db0da20be739db703f06eb1d49a0266cef5c3` and their original `offline.log` describe 569 API-owned FDEs. The refreshed inventory uses the same verifier and the same #115 binary. All seven corruption checks remain enabled. The number of calls classified as internal depends on the placement registry and cannot be used to infer a code change in #115.

## Refresh on 17 December (issue #11362 follow-up)

`--self-test` failed on main: the check that every live registered `info-api` window is in the committed owned set found 30
windows registered after the snapshot. `verify.py --generate` rebuilt `inventory.tsv` and `records.json` from the same binary
with the same verifier: 457 registered windows, 604 owned FDEs, 88 registered elsewhere (one more under dex-registry), 692 rows.
The seven corruption checks are still rejected. The check fails closed by design, so every new `info-api` registration needs
this rerun; that is the cause of the failure, not a change in #115.

A later rerun at `5cb229b14d` failed the same way on one window, `0x2f162c0` (468 B), registered by `e6d52396a7`
(info reply selector). `--generate` now gives 481 registered windows (`202,104 B`), 621 owned FDEs (`496,151 B`,
490 non-panicking), 89 registered elsewhere and 710 rows; `--self-test` still rejects all seven corruption checks.

On 18 December the check failed on three windows registered by the copy job: `0x2ed96d0`, `0x3dd4ec0`, `0x57cdcf0`,
and before the push on three vault-summary windows (`0x230f770`, `0x294ef80`, `0x5b23760`, all dependency-tagged).
`--generate` now gives 582 registered windows (`282,390 B`), 678 owned FDEs (`511,187 B`, 547 non-panicking),
89 registered elsewhere and 767 rows (offline.log). The table above shows these values. The owner table
(RE-001-node115-function-owners) names `0x3dd4ec0` an l1-shared lead (one first-party caller) and leaves `0x57cdcf0`
unknown; both inherited info-api from their source windows, so this inventory counts them only because they are
registered under info-api.

On 19 December the lead moved eight windows to orderbook (`0x23db9b0`, `0x23dbe90`, `0x23de9f0`,
`0x23de360`, `0x234e5f0`, `0x236a2e0`, `0x2427800`, `0x2427470`). They are shared order-row renderers
that orderbook, risk and action paths also call (RE-015-node115-info-api-order-render-owners). They left the inventory.
`--generate` then gives 592 registered windows (`290,752 B`), 687 owned FDEs (`519,986 B`, 556 non-panicking),
89 registered elsewhere and 776 rows. This folds in eight windows registered after the snapshot (`0x230c250`,
`0x2351960`, `0x23d3510`, `0x23d3800`, `0x23ddd90`, `0x2df1660`, `0x2ee8d20`, `0x2f0eeb0`) and new `src/`
citations. `0x23ddd90` (node115-xcopy-23ddd90) is a copy of an orderbook window and is still listed as info-api until
the hourly copy job sets its owner again from its callers. `0x2df1660` carries the rust-core dependency tag.

Since 18 December the check no longer fails when info-api windows are registered after the snapshot. It prints
`registered_after_snapshot=N` and still requires every such window to start an exact `.eh_frame` FDE. All other
checks, including the seven corruption controls, still fail closed. Rerun `--generate`
to fold late windows in and review their owners.

Since 23 December a snapshot row (owned or callee-only) that another component registers later is no longer fatal
either. All 25 callee-only FDEs are on other components' part lists (rust-alloc, rust-core, exchange, assets, ...),
so registering one there is expected. The check prints `moved_after_snapshot=N` and one line per FDE. Tampering
inside the committed files is still rejected: a new count check requires the `registered_elsewhere` rows of
`inventory.tsv` to equal `source_counts.registered_elsewhere_fdes`, and that check now rejects corruption control 6.
`--generate` re-partitions moved rows and lowers `total_function_windows_for_identity` when a callee-only row leaves.

## Vtable check (2026-12-23)

`vtables.py` lists every Rust trait-object vtable in `.data.rel.ro` with at least one function slot in the identity
scope. A vtable header is `[drop fn or 0, size, align]`, where size and align are plain words. Method slots are
`R_X86_64_RELATIVE` pointers to FDE starts and end where the next header begins. Observed (offline.log): 161 vtables,
280 function slots. Of these, 238 are in scope, 40 are registered under other components, and 2 are unregistered
and outside the scope:

- `0x2e04bc0` (1,039 B) is the drop slot of vtable `0x6452f58` (size 1,760, align 8). Its poll slot is the request
  handler `0x2e3ed10`. It calls `0x2dfc630` (Drop info request) and `0x2de0fd0` (Drop logged request future).
  Inference: this is the drop glue of the request-handler future, so its owner is info-api. Its only direct caller,
  `0x2e4c860`, is outside the scope. That caller is slot 2 of vtable `0x64513f8` (size 40). The drop of that vtable
  is `0x2df3380` (foundation, pin_project_lite), and its other slots `0x2e4c680` and `0x2e33360` are unregistered.
- `0x2cfe100` (738 B; RE-001 owner lead `crate:axum_extra`) is the method slot of vtable `0x6450450` (size 304),
  whose drop is the info-api window `0x2dee600` (Drop JSON body extractor future). It has no direct callers.

Follow-up the same day: vtable `0x64513f8` has the shape of a tower `BoxCloneService` vtable
(`[drop, 40, 8, poll_ready, call, clone_box]`). The registered axum `into_route` closure `0x2dd6b50`
(`Route::new(Handler::with_state(..))`) loads it with `lea`. Slot `+0x20` (`0x2e4c860`) loads the handler-future
vtable `0x6452f58` and calls `0x2e04bc0` on its unwind path. Slot `+0x28` (`0x2e33360`) allocates and loads
`0x64513f8` itself, as `clone_box` would. Inference: this is the boxed route service of the info handler.
`verify.py` now has a reviewed table `VTABLE_SLOTS` with four FDEs, class `info_api_vtable_slot`: `0x2e04bc0`,
`0x2e4c860`, `0x2e33360` and `0x2cfe100` (2,296 B). The table fails closed unless each FDE has exactly one
`R_X86_64_RELATIVE` pointer and that pointer is its named slot. `0x2e4c680` (poll_ready, 16 B) stays out
because two vtables point at it. The registered evm-rpc window `0x2e4c690` corroborates the reading: it is the matching call slot of the evm-rpc route. It loads the future vtable `0x6452f78` and calls that vtable's drop slot `0x2dfcbc0` (evm-rpc), just as `0x2e4c860` calls `0x2e04bc0` (offline.log). The callee-only walk starts from the owned set plus these four FDEs. Their direct callees are all registered already (foundation drop glue, plus info-api `0x2dfc630` and `0x2de0fd0`), so the walk adds no row.
Scope: 704 owned + 25 callee-only + 4 vtable-slot = **733 FDEs (510,378 B)**. After the table, `vtables.py` reports
1 unregistered out-of-scope slot target: `0x2e4c680`.

## Refresh at 979e2fa219 (2026-12-23)

`--generate` folds in five windows that vendored-crates-p14 registered under info-api with the vendored-crates tag
(serde `collect_seq` over info-api L1Map views): `0x2ead7e0`, `0x2eaefc0`, `0x2eb8dd0` (already owned, now registered),
and `0x2eafcb0`, `0x2eb29b0` (new owned FDEs). Owner walk (offline.log): `0x2eafcb0` <- foundation `0x2ebfaf0` <-
foundation `0x2f16080` <- dex-registry `0x2f151b0` <- info-api `0x2eb4e10` <- info-api `0x2ef5530`. `0x2eb29b0` <- info-api
`0x2ebe9d0` <- foundation `0x2f15e00` <- info-api `0x2f13180`. Both chains reach info-api, so the owner stays.
Result: 706 owned (489,252 B) + 25 callee-only + 4 vtable-slot = **735 FDEs (515,924 B)**, 627 registered windows.

## Refresh at e66749bc19 (2026-12-23)

Five windows registered under info-api after the last snapshot. `0x2f01c60` and `0x2f01e20` (vendored-crates serde
`[T; 2]` JSON writers) are reached from info-api through one foundation helper each (`0x2ebe140`, `0x2ec5650`) and are owned.
The profiled-lock closures `0x2a42560` (foundation `0x29b8740`, called from info-api `0x2969340`, abci_state_info_handler.rs:600)
and `0x2a49610` (query chain) stay info-api. Three more profiled-lock closures were registered under info-api only because
this inventory once listed them: `0x2a5ac50` and `0x4fc7980` (callers reach consensus execution_state.rs:128) and `0x4fc1160`
(reaches node-runtime artifact.rs:26) were moved to those components (RE-001-node115-function-owners `info_api_moves.py`,
HOP_MOVES) and are not in the scope. The vtable-slot rows `0x2e04bc0`, `0x2e4c860` and `0x2e33360` were registered under
foundation (rust-core and vendored-crates tags), so they leave the scope; `0x2cfe100` is still a vtable-slot row.
Result: 708 owned (489,728 B) + 25 callee-only (24,376 B) + 1 vtable-slot (738 B) = **734 FDEs (514,842 B)**, 631 registered
windows.

After the rebase onto 364d01f246, four more windows came in: `0x2ebdee0` and `0x2ec72d0` (p14 info views, called from info-api
`0x2f13e00`), `0x2eea240` (was callee-only, now registered; caller info-api `0x2eed5f0`), `0x2f175e0` (registered by dex-registry,
address-taken only) and the copy `0x2437740`. `0x3dd4ec0` is back under info-api: the hourly copy registration places it by
inheritance because its one caller is in a shared component. `0x23ddd90` left for orderbook. Owner doubt: the copy `0x2437740`
(drop glue, owners.tsv lead node-runtime) was placed under info-api from its two registered callers (L4 `0x23dc4e0`/`0x23dcd80`);
its six unregistered callers are orderbook and dex-registry leads.
Result: 711 owned (490,516 B) + 24 callee-only (23,822 B) + 1 vtable-slot (738 B) = **736 FDEs (515,076 B)**, 636 registered
windows.

## Refresh at f99127f233 (2026-12-23)

Twelve more windows are registered under info-api. Most are FDEs that were already owned (query-chain, src-cited and
bracketed rows such as 0x2a3af70, 0x2a3c600, 0x2a4a560, 0x2a58040, 0x2a588d0). Three callee-only rows are now registered
(0x237b7f0, 0x2a389f0, 0x2b91db0). Two new owned FDEs are rust-core drop glue registered under info-api with the rust-core
dependency tag: 0x29e9260 (ArcInner of Vec of 64-byte rows, sole caller info-api 0x2a36bc0) and 0x29e9a40 (ArcInner of Vec of
224-byte rows, sole caller info-api 0x2a59830). 0x2313e10 (callee-only before) was registered by foundation as rust-core map
drop glue, so it leaves the scope. 0x2a50930 (2,855 B) is no longer bracketed by info-api windows; its owners.tsv lead is
sysroot:std (open double claim node-runtime / info-api), so the callee-only rule does not take it either and it leaves the
scope. 0x2a51d10 changes class from bracketed residual to callee-only (sole caller foundation 0x29b4ca0, called from info-api
0x297a7d0). Caller walks are in offline.log.
Result: 714 owned (488,396 B) + 21 callee-only (21,237 B) + 1 vtable-slot (738 B) = **736 FDEs (510,371 B)**, 648 registered
windows. The count is unchanged, so progress.json keeps total_function_windows 736.

## Refresh at f0f08db722 (2026-12-24)

Sixteen more windows are registered under info-api: the seven profiled read closures of RE-012-node115-dex-named-reads
(0x2a44610, 0x2a46df0, 0x2a48550, 0x2a4ac50, 0x2a4b590, 0x2a51d10, 0x2a54310; 0x2a51d10 was callee-only, the others already
owned), eight user-query reads (0x2a37dc0, 0x2a3b6a0, 0x2a42a60, 0x2a49ce0, 0x2a4e390, 0x2a4f580, 0x2a53be0, 0x2a55b20; all
already owned) and the position row 0x2c7fd80 (already owned). Owners agree with owners.tsv (component:info-api, or a
sysroot:std lead from the inlined lock code with node-runtime and info-api inventories).
Ten rows leave the scope because other packets registered them under another component:
0x23b5a10 (foundation rust-alloc BTreeMap FromIterator), 0x29ee570 (foundation rust-core drop glue), 0x2c6fa00 and 0x2c6fdb0
(assets asset_by_name), 0x2daff70 (foundation L1Map collector), 0x2e4a270 and 0x2cfe100 (foundation vendored-crates axum
bodies of RE-001-node115-info-server-bodies; 0x2cfe100 was the vtable-slot row), 0x2eac9e0, 0x2eae410 and 0x2ec5f70
(foundation vendored-crates list writers). One src-cited FDE joins: 0x2343d20 (1,214 B, cited in response/extended.rs).
Result: 712 owned (484,682 B) + 15 callee-only (14,255 B) + 0 vtable-slot = **727 FDEs (498,937 B)**, 664 registered
windows. progress.json total_function_windows changes from 736 to 727. Command and output are in offline.log.

Refresh at bab2f31f59 (2026-12-24, third run): 16 more windows are registered under info-api. Six were callee-only rows and
are now owned: 0x236be20, 0x2371da0, 0x2380f50 (row collectors), 0x29f09e0 and 0x2ddfa00 (reply drops) and the already owned
0x234e4a0/0x2cfa630 (subAccounts rows) and 0x2666fe0 (validatorL1Votes reader) gain their window ids. New rows: 0x2f055b0
(spot-deploy gas reply builder, called by the info read closures 0x2a56b40/0x2a57250), 0x2f07400 (JsonRejection response),
six 20-byte differing-callee drops (0x29e1890, 0x29e4e60, 0x29e6680, 0x29e74a0, 0x29e9c60, 0x29ea660; they call the info
error cleanup 0x29ec3c0) and the exact copy 0x24a5b60. Owner doubt, not changed here because the hourly copy job sets the
component from the source window: all 10 direct callers of 0x24a5b60 are outside info-api (fees 0x2739570 and 0x273b200,
node-runtime 0x25dd560, serde_json 0x260ca70 and 0x2745bb0). 0x2437740 leaves (its copy entry is now node-runtime) and
0x2b7ca30 (893 B) joins as src-cited. Result: 726 owned (489,281 B) + 10 callee-only (12,387 B) + 0 vtable-slot =
**736 FDEs**, 680 registered windows. progress.json total_function_windows changes from 727 to 736.

## Reproduce & Verify

```sh
(cd research/work-items/RE-015-node115-info-api-mapped-inventory && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_info_api_mapped_inventory_115 -v
```

## Source-citation rule (2026-12-22)

A hex address in a comment under an info-api source path used to make that FDE owned. That is not
owner evidence: without a check the 2026-12-22 refresh gives 704 owned FDEs (541,180 B) instead of
696 (532,995 B) under this rule, the difference coming from comments in src/info-api tests and response files and the
residuals bracketed between them, and several of those are reached only from
dex-registry, foundation or risk code. verify.py now keeps a src-cited FDE only when a direct E8 call
from the binary-backed set (closure, registered, dispatcher, query chain, state readers, response
serializers, key entrypoints) reaches it, directly or through other kept src-cited FDEs, with at most
one pass-through hop over a foundation-registered window (generic serde_json field writers and query
helpers sit between an info caller and its callee: 0x2f16170 -> 0x2ec5180 -> 0x2ead7e0,
0x2f13750 -> 0x2ec1920 -> 0x2eaefc0, 0x2f18910 -> 0x2ec6470 -> 0x2eb8dd0, 0x2979e70 -> 0x29c7e40 ->
0x2a3ceb0, 0x297a670 -> 0x29bdc90 -> 0x2a52620). The 6 cited but unreached FDEs (0x22b45c0, 0x22b5990,
0x2a88650, 0x2ebafd0, 0x2f01c60, 0x2f063f0) are listed in records.json source_counts.src_cited_unreached
and are not owned. 0x2ebafd0 is reached from 0x2f18c00 through 0x2f19990 by a tail jump, and 0x2f01c60
only from dex-registry 0x2f16b80/0x2f16d90 through 0x2ebe140.
Register-indirect calls and tail jumps are not followed (GOT calls are, since the GOT-call section below). The bracketed-residual rule was tightened
the same way afterwards (next section).

`--generate` now gives 595 registered windows (`291,705 B`), 696 owned FDEs (`532,995 B`, 565
non-panicking), 89 registered elsewhere and 785 rows (offline.log). The two windows registered after
the previous snapshot were reviewed: 0x2e4bdc0 (rayon LinkedList<Vec<80-byte row>> drop, dependency
rust-alloc, reached from the L4 snapshot wrapper 0x273bd20 through 0x231e880) and 0x2f04f70
(perpAnnotation view, called through GOT 0x64e6db8).

## Bracketed-residual rule (2026-12-22, later)

An unregistered FDE that sits between two info-api-owned FDEs used to be owned on address adjacency alone.
That is not owner evidence either. Of the 22 bracketed FDEs, 10 are reached only from other components.
Three are called directly from evm-rpc. Seven are lock-scope closures called from a foundation "lock scope" wrapper,
and that wrapper is called from outside info-api:

| Closure | Reached from |
| --- | --- |
| 0x29e8830 | evm-rpc 0x29eab90 (direct) and unregistered 0x2a2cb70 |
| 0x2a38440, 0x2a39b80 | evm-rpc 0x2a24be0, 0x2a1f3b0 (direct) |
| 0x2a4dc20 | 0x29c1ee0 <- 0x2b215d0 (owners.tsv: proved evm-rpc, evm_rpc/src/evm_rpc.rs:466) |
| 0x2a54c40, 0x2a59160 | 0x29cae70 / 0x29b4360 <- 0x2af8be0 (proved consensus, node/src/consensus/server.rs:530) |
| 0x2a5ac50 | 0x29be600 <- 0x2af7150 (proved consensus, node/src/consensus/execution_state.rs:128) |
| 0x2a45950, 0x2a4fc50 | 0x29c61c0 / 0x29d80f0 <- 0x2af0660, 0x2cbbbe0 (node-runtime leads) |
| 0x2a51460 | 0x29d0dd0 <- 0x2ad7140, 0x2cad9b0 (node-runtime leads) |

The other 12 are reached from info-api query chains through the same kind of wrapper (for example
0x29789a0 -> 0x29c3bc0 -> 0x2a44610 -> 0x297b8c0, 0x29780e0 -> 0x29d3de0 -> 0x2a389f0).
verify.py now keeps a bracketed FDE only when a direct E8 call chain reaches it from the other
info-api-owned FDEs. That is the same rule as for src-cited FDEs, with at most one foundation hop.
The 10 above are listed in records.json source_counts.bracketed_unreached and are not owned.
Their owners (evm-rpc, consensus, node-runtime) are leads from the caller walk and are not registered here.

`--generate` now gives 594 registered windows (`291,647 B`), 683 owned FDEs (`512,818 B`, 552
non-panicking), 89 registered elsewhere and 772 rows (offline.log). Ten owned rows dropped are the
bracketed FDEs above. Three more changed because of registry changes on main since the previous snapshot:
0x2ebed90 (now registered under risk, fp-p14-risk-health), 0x231a970 and 0x474dde0 (now registered under foundation).
The caller walk behind the table is caller_walk.py; its output is in offline.log.

## GOT calls (2026-12-22, later)

The reach rule also follows `call/jmp [rip+disp32]` (FF 15 / FF 25) when the slot carries an
R_X86_64_RELATIVE relocation whose addend is an FDE start. One FDE is added that way: 0x2f063f0 (1,842 B).
Its .rela.dyn entry at file offset 0x14e3b0 fills GOT slot 0x64e7f28. The only rip-relative uses of that slot are
`call [rip]` sites at 0x514d4c4, in the registered info-api Position row builder 0x514d080, and at 0x2c80135,
in its unregistered twin 0x2c7fd80. src/info-api/src/position.rs and src/node115-risk-candidate-scan describe it as the
info_server f_types/position.rs liquidation-price candidate scan. An earlier line here called it a Leverage
serializer; that was wrong. owners.tsv lists it as an assets lead from inlined Locations only. No bracketed FDE
comes back under the GOT rule. Refresh: 684 owned FDEs (514,660 B, 553 non-panicking), 594 registered, 773 rows.

## Owner decisions applied (2026-12-22, later)

RE-015-node115-info-api-core-owners decided that 0x2aeaef0 (22,372 B) and 0x2cb6500 (22,239 B) are node start-up
code (component node-runtime). Their info_server Locations are inlined from abci_state_info_handler.rs. It also
decided that 0x29837a0 is revm inspector code (component evm). The inventory still owned the first two through the
legacy closure list and src citations. verify.py now has an OWNER_MOVED table naming those decisions. No
source may make those FDEs owned, and they are not used as callers for the reach rules. records.json lists them
under source_counts.owner_moved. 0x29837a0 was not owned before; it is listed so that no future source adds it.
One more FDE drops as a result: 0x2504af0 (1,346 B, the constructor cited in src/info-api/src/response/vault_summaries.rs).
Its only callers are 0x2aeaef0 and 0x2cb6500 (offline.log, caller_walk.py), so it is now src_cited_unreached.
Refresh: 681 owned FDEs (468,703 B, 552 non-panicking), 594 registered, 770 rows.

## Identity scope and denominator (2026-12-22, callee-only rule)

`total_function_windows_for_identity` was `null` because the owned set calls functions that no rule had
decided. `verify.py` now builds a global caller index over `.text` (every `E8` call and every `FF 15` / `FF 25`
GOT call through a `R_X86_64_RELATIVE` slot whose target is an `.eh_frame` FDE start) and adds a fixed point:
an FDE joins the identity scope as `info_api_callee_only` when

1. it starts no registered node115 window (any component),
2. every caller FDE is already in the scope (owned set or an earlier callee-only FDE), and
3. the RE-001 function-owners table (`owners.tsv.gz`) names no owner for it other than `component:info-api`
   (24 rows) or leaves it `unknown` (2 rows: `0x2ed6590`, `0x420db30`, both reached only through GOT slots).

Result at this snapshot: 26 callee-only FDEs (20,668 B), so the scope is 694 owned + 26 = **720 FDEs
(496,615 B)**. `verify.py --self-test` checks that the committed total equals owned + callee-only, that the
committed callee-only rows match `records.json`, and that none of them is registered under another component
on the live registry (fail closed). Control 4 now rejects a total that is off by one.

Observations from the hand review (offline.log has the caller walk; the disassembly was read with capstone and is not committed):

- Most callee-only rows are generic monomorphs compiled into info-api code: `Vec` collect / `from_iter`
  bodies with jemalloc allocation (`0x23180c0`, `0x23477a0`, `0x235ed60`, `0x2360db0`, `0x236be20`,
  `0x237b7f0`, `0x2380f50`, `0x23b5a10`), drop glue (`0x29e5e80`, `0x29f09e0`, `0x2b91db0`, `0x2ddfa00`,
  `0x2eea240`), serde_json `Value` map writers that insert through `IndexMap` (`0x26eb830`, `0x26ebe80`,
  `0x26ec100`, callers `0x273bf30` / `0x273f3b0`), an `IndexMap` / hashbrown insert (`0x2b7cdb0`) and the axum
  `Json` response body writer (`0x2e49700`, strings `application/json` and `text/plain; charset=utf-8`).
- `0x2c6fa00` / `0x2c6fdb0` (940 B each; 28 bytes differ, in adjacent pairs that look like rel32 displacement low bytes, not checked field by field) look up a name through
  the GOT slots of `dex_clearinghouses_get_by_name` (`0x446af70`) and `perp_meta::asset_by_name` (`0x421a8b0`).
  The assets part lists also hold them (allocated by address proximity). Their only callers are the four info
  JSON decoders `0x22b6490` / `0x22b6cd0` / `0x22b7510` / `0x22b7d50`.
- `0x2ed6590` calls the registered info-api window `0x2ee5bc0` (userFees staking-discount tiers) and is reached
  only through GOT slot `0x64e6da0` from the state reader `0x297b000`.

Inference: rows of the first kind are dependency code (`rust-alloc`, `rust-core`, `serde_json`, `axum`,
`indexmap`). They stay in the denominator because the identity gate needs every function that info-api code
compiles in. When they are registered under info-api they must carry the dependency tag (not first-party
credit). Counting them makes the denominator larger, not smaller.

Not covered (unknowns): calls through vtables and other indirect calls without a GOT slot. `E9` tail calls are
checked by `tailcalls.py` (capstone decode of every scope FDE): one unregistered target lies outside the scope,
`0x25dd560` (from `0x22b89c0`). It is a JSON order-row serializer (keys `coin`, `side`, `limitPx`, `oid`,
`triggerPx`, `tif`, `cloid`; the owners table names `component:node-runtime`, and the reviewed order-row renderers
went to orderbook), so the rule leaves it out. When a callee-only row is later registered under another component, the
self-test fails, and `--generate` moves it out of the scope.

Registry drift folded in by this run: 11 windows registered under info-api since the last snapshot,
all moved by the dex-registry lead by caller walk (`e2b59ce466`, `239d3fea81`, `e78dd4cbf4`): `0x2ed83c0`,
`0x2ee2640`, `0x2f164a0`, `0x2f16880`, `0x2f16a00`, `0x2f16b80`, `0x2f16d90`, `0x2f16fa0`, `0x2f170f0`,
`0x2f17210`, `0x2f173b0`. With them `0x2f175e0` and `0x2f17800` became bracketed residual rows (owned).

## Refresh 2026-12-22 (owner moves, foundation hop in the callee-only rule)

Two windows left info-api by caller evidence (RE-001-node115-function-owners `info_api_moves.py`):
`0x2a38440` (eth_usingBigBlocks flag read, both call sites in evm-rpc `0x2a24be0`) to evm-rpc, and `0x3dd4ec0`
(differing-callee copy whose one caller is the l1-shared vote helper `0x451db50`) to l1-shared. The second was an
owned registered row and is gone from the owned set.

With `0x2a38440` out, `0x2a389f0` was no longer bracketed by info-api FDEs and dropped out together with its
four callee-only descendants (`0x29f09e0`, `0x2b91db0`, `0x236e390`, `0x2371da0`, `0x2c80a40` through it).
Adjacency was never the evidence: its one caller is the foundation lock-scope wrapper `0x29d3de0`, whose one
caller is info-api `0x29780e0`. The callee-only rule now allows the same single foundation pass-through hop as
the reach rule: a foundation-registered window counts as in scope for the caller test when it has callers and all of
them are in the scope (it is not added itself). This brings `0x2a389f0` back as callee-only and adds
`0x2313e10` (reached only through four foundation `Vec<T>` drop instances, each called only by owned `0x2a48e80`)
and `0x29ee570` (callers: owned `0x2a56420` and two foundation Box cleanups that only `0x2a56420` calls).
offline.log has the caller walk.

Registry drift folded in: L4 book windows and the profiled read closures registered under info-api by other
sessions (now `registered` rows), the request field writers `0x26eb830` / `0x26ebe80` / `0x26ec100` (now
registered info-api, owned), `0x29e5e80` and `0x2ebb830` (registered under foundation, now outside the scope).

Result: 704 owned FDEs (483,706 B) + 25 callee-only (24,376 B) = **729 FDEs (508,082 B)**, 622 registered info-api
windows, 815 rows. `tailcalls.py` still finds one unregistered out-of-scope jmp target, `0x25dd560`.
