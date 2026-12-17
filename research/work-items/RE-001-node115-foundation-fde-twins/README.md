# RE-001: Foundation FDE twins in node #115

- Component ID: foundation (window attribution inherited from each canonical window; 1,233 of 1,323 carry the canonical's public `dependency` tag)
- Target release and full SHA-256: Linux x86-64 hl-node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (byte comparison) plus explicit unresolved relocation identity
- Registry: windows are written to the shard `research/byte-windows/fde-twins-foundation.json`, listed in `research/byte-windows.json`.
- Scope: complete `.eh_frame` FDEs in `.text` that overlap no registered node #115 window and whose whole body repeats an already registered offset-aligned foundation window. Excluded: TLS/relaxed relocations, partial FDEs, windows shorter than 24 bytes, and any gate change.

## Follow-up to upper-twin retirement

Commit `fe03a5a501` retired eight upper canonicals still referenced by
19 foundation windows. Verification first failed on `node115-upper-twin-475b9e0`.
[The audit](retired-canonicals.json) retains the 19 original comparisons and
registry rows, along with all 135 resolved fields in the lower, upper and
original compiler-sibling FDEs on #115.

At `0x27760e0`, `0x2c87cd0` and `0x2dda650`, each 226-byte body agrees with the
[compiler input](../RE-009-node115-abci-hash-batch-identity/compiled.json) for
`0x22fc7f0` outside six recorded relocation fields. All six destinations also
agree, corroborated at `0x29e2460` and `0x2c9fb70`. These three IDs now refer
directly to the archived compiler input. This does not establish identical
source types. The remaining 16 windows (4,392 bytes) differ from their original
siblings at 53 fields in total and have no equal-destination live counterpart
among same-size windows. In particular, `0x36cf2f0` agreed with the retired
`0x3d839f0` but differs from `0x22fc7f0` at offsets 79 and 214.

The foundation packet now contains 1,307 rows and 298,879 bytes. The original
compiler comparisons have 273,188 raw-equal bytes. Of 506 Wave 3 placements,
498 survive with their active source and evidence unchanged, including two
of the three direct matches. The eight retired partial placements leave all
their differing fields unresolved. Their earlier inputs and predictions stay
available to replay Wave 3 without registering them. The original comparisons
below remain historical. The foundation FDE twin test replays the audit and
18 mutations of relocation operands.

The original Wave 3 double build failed at `0x2823500` after retirement
because its active source was gone. Historical replay now uses the eight
original compiler slices, verifies their masked hashes and reproduces all
1,117 previous comparisons. Of those, 1,109 retain their active spans. The
eight retirements remove 140 bytes of Wave 3 gains. The current foundation
shard has 279,308 raw-equal bytes, including 6,120 Wave 3 placement gains.

## Question

Which unwind-indexed functions that are not yet in the measured denominator have bodies that the pinned compiler output of an existing foundation window already reproduces, and which relocation targets remain unproven?

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-001-node115-foundation-fde-twins/rebuild.py --register
python3 research/work-items/RE-001-node115-foundation-fde-twins/rebuild.py --dependency --register
python3 research/work-items/RE-001-node115-foundation-fde-twins/rebuild.py --component --register
python3 -m unittest tests/test_foundation_fde_twins_115.py
```

`--reregister` skips the search: it reloads `windows.json`, drops any twin that a newer registered window now overlaps or whose canonical window was removed, or whose compiler bytes no longer appear in the canonical row or its `prior_candidate` chain (counted under rejected trials) and registers the rest. It is used to resolve registry merge conflicts; a full `--register` run finds a superset.

`make fde-index` writes `work/index/node-115-fde.tsv` from a static `.eh_frame` parse. The script authenticates the ELF digest, reads section headers, the FDE index and `research/byte-windows.json`. It never executes captured code. Candidates are found by FDE length plus an instruction shape (capstone 5) that masks only RIP-relative displacements and rel32 call/jump immediates; the shape is a filter only.

## Evidence and comparison

A candidate is accepted only if all of the following hold:

1. It is one complete FDE extent and overlaps no non-twin registered node #115 window.
2. Its length equals the canonical window, and `tools/byte_progress.compare` on the canonical window's own pinned compiler bytes (the current row or an earlier version in its `prior_candidate` chain, recorded as `canonical_version`; a later link placement may replace a canonical row's source with linked bytes) and relocation records returns `relocation_qualified` (every byte outside the recorded relocation fields is equal).
3. Every relocation is PC-relative (kinds 2, 4, 9, 41, 42) with no relaxation, and each resolved destination falls in the same ELF section as the canonical's; every `.text` PLT32/PC32 destination is itself an FDE start.

| Metric | Value |
| --- | ---: |
| Accepted twins | 1,323 |
| Bytes compared | 303,271 |
| Raw-equal bytes | 277,133 |
| Raw-equal whole windows | 13 |
| Canonical windows reused | 257 |
| Relocation fields | 6,904 |
| Fields resolving to the canonical's own destination | 4,334 |
| Twins whose every destination equals the canonical (includes the 13 without relocations) | 239 |
| Rejected trials: non-relocation byte difference | 2,852 |
| Length range (bytes) | 25 to 2,427 |

Raw log: `offline.log` holds the register summary and destcheck output behind these numbers.

Normalization mask: only the 4-byte relocation fields listed per record in `windows.json`. The test re-reads every target body, rechecks its SHA-256, recompares it and flips one unmasked byte per twin, which must fail.

## Limitations

- 2,405 relocation fields reach a different destination than the canonical. These twins are distinct monomorphizations that share machine code. Their callee/data identity is **unverified**, and each registry label says so. They count as relocation-qualified bytes, not as recovered source for the different callee.
- Component and dependency attribution is inherited from the canonical window. Caller-based ownership of each twin is not established, and a shared generic helper counted here is not foundation completion.
- No gate is requested. The foundation `identity` gate remains false.

## Historical rule (h) audit before upper-canonical retirement (2026-12-17)

Rule (h), applied to the upper-twin packets in fe03a5a501 (issue 3929), allows a twin to reuse a sibling's source only when every relocation-masked site resolves to the same destination in both. This packet's acceptance rule 3 only requires the same ELF section. `rule_h_audit.py` recomputes both destinations of every PC-relative field from node 115 bytes. It changes nothing in the registry, and writes `rule-h-audit.json` (the open windows, their current registry source and the files that cite them) and `rule-h-audit.log`:

| Set | Registered | Every field same destination | Some field elsewhere | of which source now raw-equal | Rule (h) open | Open and cited by other packets |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| foundation | 1,323 / 303,271 B | 239 / 29,616 B | 1,084 / 273,655 B | 114 / 32,174 B | 970 / 241,481 B | 367 / 90,391 B (21 files) |
| dependency | 134 / 20,594 B | 37 / 3,477 B | 97 / 17,117 B | 8 / 1,124 B | 89 / 15,993 B | 0 |

"Source now raw-equal" means the registry entry's current source bytes equal the target, for example after the zero-peeking relocation placement of RE-001-i3906-foundation-relocations-wave3 was integrated. The masked sites of those twins are stated explicitly instead of hidden. The 970 + 89 open twins still credit the canonical's source for a body that calls other functions or reads other data. Under rule (h) they should be retired. That is not done in this commit, for two reasons:

- 367 of the open foundation twins are cited by id in 21 files of other packets. Several of them are verifiers that resolve a callee through the registered twin window. Those packets must first take the callee by VA or by its own window.
- The integration layer replaced the registry source of many twin windows. So a retirement must remove registry entries by id. A rerun of `rebuild.py --register` would overwrite those integrated sources.

Separately, 19 foundation twins (5,070 B) have a canonical window that is no longer registered. Their canonicals were upper-twin windows retired in fe03a5a501. They are listed under canonical_not_registered in rule-h-audit.json and should be retired with their canonicals. RE-001-i3906-foundation-relocations-wave3 places relocations for some of them, so the retirement has to be coordinated with that packet. Until then the recompare test skips exactly that recorded list and asserts that it matches the registry.

## Public-library twins owned by other components (`--dependency`)

`python3 research/work-items/RE-001-node115-foundation-fde-twins/rebuild.py --dependency --register` runs the same search and acceptance rules with a different canonical set: registered offset-aligned windows that carry a public `dependency` tag (rust-core, rust-alloc, rust-std, vendored-crates, ...) but belong to a component other than foundation. Candidates are limited to FDEs below the `.text` midpoint `0x3c04e80`; FDEs at or above it are the `RE-001-node115-upper-twins` packet's scope. Foundation twins are registered first and block overlapping candidates. Records go to `windows-dependency.json`, windows to the shard `research/byte-windows/fde-twins-dependency.json` with ids `node115-fde-deptwin-*`. Each window inherits the canonical's component and dependency tag, as the upper-twin packet does; that is allocation by sibling, not caller-based ownership.

| Metric | Value |
| --- | ---: |
| Accepted twins | 134 |
| Bytes compared | 20,594 |
| Raw-equal bytes | 18,346 |
| Raw-equal whole windows | 5 |
| Canonical windows reused | 59 |
| Relocation fields | 595 |
| Fields resolving to the canonical's own destination | 363 |
| Rejected trials: non-relocation byte difference | 212 |

The same limitation applies: fields with a different destination are unverified callee/data identity.

## First-party twins owned by other components (`--component`)

`python3 research/work-items/RE-001-node115-foundation-fde-twins/rebuild.py --component --register` (added by the audit lane, #3929) runs the same search and acceptance rules with a third canonical set. Canonicals are registered offset-aligned windows of a component other than foundation that carry no `dependency` tag, are not twin windows themselves (no `twin` in the id, no "reused for an FDE twin" source kind), and are at least 24 bytes. As in `--dependency`, candidates are limited to FDEs below the `.text` midpoint 0x3c04e80, because the upper half belongs to RE-001-node115-upper-twins. The twins go to `research/byte-windows/fde-twins-component.json` with the prefix `node115-fde-comptwin-`, and the records to `windows-component.json`. The gap was found by [RE-001-node115-residual-twin-classes](../RE-001-node115-residual-twin-classes/README.md): 435 lower-half members of residual twin classes had a registered first-party sibling of another component, and neither of the earlier canonical sets covered them.

| Metric | Value |
| --- | ---: |
| Accepted twins | 517 |
| Bytes compared | 88,427 |
| Raw-equal bytes | 77,899 |
| Raw-equal whole windows | 0 |
| Canonical windows reused | 130 |
| Relocation fields | 2,758 |
| Fields resolving to the canonical's own destination | 1,692 |
| Twins whose every destination equals the canonical | 106 |
| Rejected trials: non-relocation byte difference | 1,001 |
| Rejected trials: text destination is not an FDE start | 4 |
| Dropped: strict component (action-wire), a relocation destination differs | 48 |
| Length range (bytes) | 25 to 951 |

By canonical component (twins / bytes): evm-rpc 160 / 24,150; abci 101 / 22,867; consensus 122 / 12,766; dex-registry 14 / 7,009; risk 9 / 4,637; transport 10 / 2,990; action-wire 12 / 2,712; bridge 16 / 2,645; exchange 16 / 2,407; storage 29 / 2,198; assets 12 / 1,768; orderbook 2 / 936; info-api 5 / 523; vaults 1 / 301; node-runtime 3 / 294; serialization 3 / 174; constants 2 / 50.

The limitations above apply in full. Component attribution is inherited from the canonical and is not caller-proven. When several canonicals of different components match, the first one by canonical start is used. On the second run (more canonicals registered), 73 of the first 393 twins switched canonical and 70 changed component, for example 18 from assets to abci. Treat per-component twin counts as allocations, not ownership. 1,066 relocation fields reach a destination other than the canonical's own, so those twins are distinct monomorphizations whose callee/data identity is unverified, and each label says so. These windows add relocation-qualified bytes. They do not recover source for the differing callees, and no gate changes.

### Strict twin rule for action-wire (audit follow-up, 2026-12-17)

The audit of 2026-12-17 found action-wire twins that credit source to functions the source does not produce. node115-fde-comptwin-36b1600 (10,621 B) and node115-fde-comptwin-2bcbbf0 (10,613 B) reused the RE-010 Action serializer build of 0x36b3f80/0x2bce570, but none of their 90 call destinations coincide with the canonical ones and the jump-table base differs. They are other serializer instantiations (0x36b1600 is the full Action::serialize), and no committed source builds them. Eight Serialize-for-Cancel/Side/BuilderShare/TwapDetails/TwapTrigger twins load string literals other than those the compiled source writes. AGENTS rule (h) allows twin reuse only when call destinations, jump tables and referenced .rodata literals equal those of the canonical. `rebuild.py --component` now applies a strict filter to canonicals whose component is listed in `STRICT_COMPONENTS` (currently `action-wire`): a twin is rejected when any relocation field resolves to a destination other than the canonical destination. The filter applies in the search path and in the `--reregister` path. The rerun dropped 48 action-wire twins (29,754 B compared). The 12 action-wire twins kept (2,712 B) have every relocation destination equal to the canonical. Other components keep the earlier rule; their owners decide whether to join `STRICT_COMPONENTS`. Raw log: the last section of `offline.log`.

## Destination check (negative result)

`python3 research/work-items/RE-001-node115-foundation-fde-twins/destcheck.py` classifies every relocation field whose destination differs from the canonical's. Result at 1,325 twins, before the reregister recorded at the end of offline.log (1,086 with a differing destination):

| Differing destination | Fields |
| --- | ---: |
| `.text`, both destinations registered, different source bodies | 1,094 |
| `.text`, neither destination registered | 481 |
| non-`.text` (data, rodata, GOT) | 515 |
| `.text`, twin destination unregistered | 310 |
| `.text`, both registered with the same source body | 124 |
| `.text`, canonical destination unregistered | 51 |

Only 38 twins have every differing `.text` destination in a window with the same source body as the canonical's callee. The rest call distinct registered functions, so these twins are separate monomorphizations, and the canonical's source does not identify their callees. Function-level relocation identity stays unverified for those twins.

## Next question

Open: the 791 unregistered `.text` destination fields above (481 + 310) are candidate windows. For the 1,086 twins with differing destinations, resolve each differing destination to a registered window, or record it as an unregistered FDE, so that relocation identity can be upgraded from section-level to function-level.

## Strict rule (h) for abci canonicals (#3923)

Audit finding (2026-12-17): relocation masking let component twins that load different string literals or call different functions be credited as copies of an abci canonical. Example: `node115-fde-comptwin-14d3480`, credited as the abci "state diagnostic quoted duration" formatter (0x2772a90), loads a different `.rodata` literal (0x459bb0 instead of 0x458ea8) and calls 0x15eb2a0 instead of 0x24a7ad0.

`abci` is now in `STRICT_COMPONENTS` in `rebuild.py`, next to `action-wire`. The `--component --reregister` rerun drops 93 twins of abci canonicals (21,231 B, 19,622 raw-equal B). The component shard goes from 517 twins / 88,427 B to 424 twins / 67,196 B. The 8 abci twins that resolve every site alike (1,636 B) stay.

`rule_h_abci.py` checks this independently. It recomputes both destinations of every PC-relative relocation field from the node #115 bytes, compares them with the recorded `relocation_destinations` and asserts that every remaining abci record resolves alike. `rule-h-abci-before.json` is the same computation on the records before the rerun: it lists the 93 retired twins with their differing sites. Its count (93 records, 21,231 B) equals the rebuild.py drop. Raw run in `offline.log`.

## Rule (h) for every component canonical (#3929)

The rule (h) check that `rule_h_abci.py` applies to abci, run over every component (`rule_h_twins.py component`), showed the problem was general. Before this rerun, 318 of the 424 recorded component twins (52,177 B; 793 of 2,320 masked sites) reached a callee, `.rodata` literal or data slot other than the one their canonical window reaches. The largest groups were evm-rpc (125 twins / 19,195 B), consensus (79 / 8,131 B), storage (29 / 2,198 B), exchange (14 / 2,234 B) and dex-registry (12 / 6,917 B). In those twins the canonical source does not describe the function. Relocation masking hid a different monomorphization or a different literal.

`rebuild.py --component` now applies the strict filter to every canonical component (`STRICT(w)` returns true in component mode), replacing the per-component `STRICT_COMPONENTS` opt-in. The `--component --reregister` rerun keeps **106 twins / 15,019 B** (13,380 raw-equal B, 420 relocation fields, all 420 resolving to the canonical destination). It drops 318 twins / 52,177 B from the component records. Of those, **256 twins / 45,402 B are retired** from the registry.

The other **62 twins / 6,775 B (all evm-rpc) stay registered**, because 1f24c4dd8b (PR 11234) promoted them in place to RE-002 `*-link/linked-code.bin` bodies. That is node-placed operand credit, and the owner has not yet decided on it on #3929. Their pre-filter records are moved unchanged to `windows-component-promoted-hold.json` so that each promotion keeps a valid `prior_candidate` pointer. If placed credit is withdrawn, they go with it; if it is accepted, they still fail rule (h) as twins of the canonical source, so the decision on them stays open. `rebuild.py` now preserves in-place promotions on any component rerun. 26 kept twins also carry a 1f24c4dd8b promotion. All 88 promotions are byte-identical to before this rerun, and their prior relocations resolve to the same lists. The retired and held windows were registered in 07da3260d and 5b3e5c5c5. Registry labels of the non-promoted kept twins now read `every relocation destination equals the canonical one` instead of `relocation destinations unverified`.

`rule_h_twins.py MODE` recomputes both destinations of every PC-relative relocation field from the node #115 bytes. It checks them against the recorded `relocation_destinations` and asserts that no recorded twin of that mode differs. `rule-h-component-before.json` is its `--snapshot` output on the windows-component.json as committed in 3abee3db4a (after the action-wire and abci drops, 424 records). It lists all 318 records with their differing sites. Raw runs are in `offline.log`; `tests/test_fde_twins_rule_h_115.py` checks the result.

Consumers: `RE-011-i3922-evm-rpc-relocations-wave1-115` and `RE-012-i3927-node-runtime-first-party-logic-wave11` (both unregistered or placed packets) replay unchanged from their pinned inputs; see their README notes. The dependency and foundation modes are audited separately by `rule_h_audit.py` (foundation lane, 53d11a2e63) and are not changed here.

### Strict component search on main f1787a3a0e

A fresh `rebuild.py --component --register` search under the strict filter (not `--reregister`) finds **111 twins / 16,588 B**. These are the 106 kept above, with no canonical or source change, plus **5 newly registered twins / 1,569 B**: abci l1map drop 0x29315e0 (3 x 309 B), assets b15 0x54f2dd0 (552 B) and staking l1map into_iter drop (90 B). All 462 relocation fields of the 111 records resolve to the canonical destination. Each canonical is a compiled `bodies.bin` body, not a placed body. One of the new twins, `node115-fde-comptwin-38ede80`, was among the 318 retired above. It returns because it now matches the staking canonical at every site. As with every twin here, its component follows the first matching canonical, which is an allocation, not an ownership proof.

Two guards were added. `LEFT_TO_OWNER` keeps 0x2a9eec0, 0x2c8be50 and 0x2ddf590 out; these are 57 B strict copies of the exchange drop 0x2ca2d10. RE-008-node115-consensus-identity-batch-17 names them `drop_in_place::<Option<messages::L1Map<[u8; 32], ()>>>`, a consensus type, and compared them without registering them, because earlier component twins held the extents. Rule (h) attributes code to its owning component. `PREV_CANON` keeps the canonicals of existing records eligible even after another lane re-tags them, for example the evm-rpc forwarder drop glue tagged `vendored-crates` by 618b37ec02. Without it, a search would drop their twins. The 9 such twins now carry their canonical updated `source_kind`.

The shard has 173 windows (111 records + 62 held), and all 88 in-place promotions are unchanged. Every `relocations` and `prior_candidate` pointer resolves to the same relocation list before and after. Raw run in `offline.log`.

## Held twins retired after PR 11254

PR 11254 withdrew the 1f24c4dd8b placed credit. The 62 held evm-rpc twins (6,775 B) fail rule (h), so they are retired like the other 256. windows-component-promoted-hold.json keeps their records with status retired. The 26 strict twins that the PR put back on their twin source were relabelled to the strict suffix. The shard now holds exactly the 111 strict records; 71 of them carry a placed.bin promotion from the relocation waves (placed-operand policy review, left alone). Log: offline.log, last section.
