# RE-009: node #115 state-export MessagePack serializer boundary `0x3c13960..0x3c154c1`

- **Task / component**: `RE-009` storage/state roots, `abci` component. This is the bounded next #115 item for the still-unregistered state-export binary serializer; it is distinct from the delivered RE-003/RE-004/RE-005/RE-006/RE-007/RE-008 packets.
- **Bounded question**: What is the exact boundary contract of the 7,009-byte serializer FDE `0x3c13960..0x3c154c1`: its direct caller `0x422ed40`, outer/inner map headers, `exchange` key, observed named-field offsets, result/error propagation, complete 59-field order, and child-helper closure?
- **Target release and full SHA-256**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, declared size `105896032`. The checkout contains only the 134-byte Git LFS pointer (`ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e`); it is not hydrated.
- **Source/reference commit**: repository base `ade211cb0b78f171790529127998a11aa13c8f61`; all pinned observations come from repository evidence files listed in `census.json`. No reference source was copied.
- **Claim status**: FDE coordinates, size, raw body hash, caller edge, options bytes, map-header bytes, literal name, and field offsets are repository-recorded static **observations** (see evidence files). Fixture questions are **inferences**. Target behavior and all 12 fixtures are `unresolved_not_run`: the target was not executed.
- **Authorization**: target execution `not_authorized`; independent execution approval required under RE-003; artifact hydration `not_done`; no network needed; no GitHub issues/comments/reviews/PRs created or edited; no gates changed.

## Why this is the next bounded task

`docs/TASKS.md` RE-009 (P1) asks for storage/state-root serialization/hash ownership evidence. `docs/PROGRESS.md` has 2,270 RE-009 rows and 143,983 total rows, but **0 rows naming `3c13960`** and 0 naming `exchange-state` or `state-export`. In `research/work-items`, 909 RE-009 directories exist; 25 reference `0x3c13960` only as context, 0 directories are dedicated to this FDE, and the nearest packets explicitly leave it out: `RE-009-node115-abci-third-writer-field-copies` states it “does not claim anything about `0x3c13960` itself”; `RE-016-state-writer-115` and `RE-008-user-value-text-writer-115` exclude the binary serializer `0x3c13960`; `RE-009-state-export-route-115` excludes each serializer callee. The merged window registry (`research/byte-windows.json` plus 362 shards) contains **0 windows overlapping** `[0x3c13960, 0x3c154c1)`.

Overlap census: the new packet path did not preexist; open PRs at census are 3 (#12044, #12045, #12052), all unrelated to this serializer/packet; 0 overlap. Merged PRs checked: RE-007 PR #12064 (`81b081c676ac9fbe195c77377306a324527cbea2`, packet commit `a278bee0f7`), drift-repair PR #12070 (`4b7577a2bb`, which modifies shared registry evidence `research/byte-windows.json` only with 0 windows overlapping `[0x3c13960, 0x3c154c1)`), and loader-handoff PR #12071 (`ade211cb0b`), all with 0 packet/FDE overlap. No GitHub issues/comments/PRs were created or edited by packet authoring and no gates changed.

## Recorded observations (from pinned evidence, not target execution)

| Item | Recorded boundary | Evidence |
| --- | --- | --- |
| FDE | `0x3c13960..0x3c154c1`, `7009` bytes; file offset `0x3c12960`; FDE `0xe51184`; CIE `0xca6ed8`; body SHA-256 `290b189680a9d08a432c8da1c696f5975e6aa88d33bef5d40eb40248ae43d54d` | `RE-009-abci-state-export-115/extents.tsv`; `RE-001-node115-fde-residual-ledger/residual.tsv` |
| Caller | Only direct caller `0x422ed40`, call site `0x422ee82`; upstream state-export writer call sites include `0x2ae4f3f` and `0x2cdf03b` | `RE-009-node115-abci-third-writer-field-copies/README.md`; `RE-009-abci-state-export-115/README.md` |
| Options / headers | Options bytes `00 04 00 01` followed by zero; flag byte `+0xb = 1`; normal-capacity path emits outer map header `81`, literal `exchange`, inner map16 header `de003b` (count 59) | `RE-009-abci-state-export-115/README.md`; `RE-008-user-value-text-writer-115/README.md` |
| Known named fields | 10 recorded names/offsets: `cls +0x7c0`, `spot_infos +0x90`, `token_infos +0xa8`, `canonical_tokens2 +0xc0`, `allow_duplicate_token_names +0x3e8`, `fee_schedule +0x7d8`, `unrewarded_users +0x930`, `user_states +0x888`, `user_to_main_agent +0x1fd0`, `address_to_nonce_set +0x20a8`; 27 literal-writer reference candidates total | `RE-009-abci-state-export-115/README.md` |
| Child coverage | 29 child field-serializer copies registered under `0x3c13960`/`0x422ed40`; 31 `rmp_serde::serialize_field` FDEs include copies called from `0x3c13960` | `RE-009-node115-abci-third-writer-field-copies/README.md`; `RE-009-i3923-abci-rmp-serde-wave12/README.md` |

Not established here: complete ordered 59-field schema, types, flag-zero semantics, growth/error-path details, input mutation, output-buffer ownership/cleanup, helper semantics, runtime reachability, state-root or snapshot compatibility.

## Snapshot evidence

`docs/PROGRESS.md` and `research/byte-windows.json` are regenerated by `make catalogue` and by every registration, so
`census.json` pins them as the snapshot of the census commit (`snapshot_commit`, `ade211cb0b`), not as the live files.
The verifier checks those digests against that commit's blobs when git history is available and then recomputes every
progress count from the snapshot. The other 11 evidence files stay pinned live.

The [compact Exchange writer](../RE-009-node115-abci-exchange-writer/README.md) subsequently compared the entire
7,009-byte interval. The live checks allow that single window only with its pinned shard record, compiler body,
evidence digests and corresponding generated progress row. Any additional or changed overlap still fails.
The zero-overlap counts above describe the census commit. The twelve historical fixtures remain unexecuted.

## Scope

Included: digest-pinned packet schema/plan/census/cases/records, offline verifier, 12 frozen not-run fixtures, manifest and mutation controls, overlap/census evidence. Excluded: executing or hydrating the node, disassembling new bytes, reconstructing serializer/helper code, changing gates, or touching GitHub issues/comments/PRs.

## Reproduce

```sh
python3 research/work-items/RE-009-node115-exchange-rmp-writer-boundary/verify_packet.py --repo-root .
python3 -m unittest tests.test_re009_exchange_rmp_writer_boundary_115
(cd research/work-items/RE-009-node115-exchange-rmp-writer-boundary && sha256sum -c MANIFEST.sha256)
```

All 12 fixtures remain `not_run` (`execution_authorized=false`). The records describe the authoring checkout, which held only the pinned LFS pointer; in a checkout that fetched LFS (CI) the verifier accepts the target ELF only at the pinned size and SHA-256. Neither state runs it, and execution still needs separate approval.
