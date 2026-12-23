# RE-007 #3920 · DEX ownership and live comparison review

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static data reads and independent instruction decoding only. No target execution, source rebuild,
registration, progress edit or gate request. The quantitative review below refers to the
registry at `f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c`. Use the live command to check another revision.

**Four registry operations were absent from the previous inventory.** The five previously open
addresses plus all current first-party registrations would give 584 functions. Including the four
additional operations gives a provisional 588 and 730,668 bytes. This working count includes disputed
assignments and incomplete helper coverage. The full identity denominator remains open.

## Reproduce

Run from the repository root with Python 3, Capstone 5.0.7 and the local
`RE-001-node115-function-owners/owners.tsv.gz` LFS object. The verifier checks its full digest.
The ordinary check reads the pinned review revision with Git, recomputes every table and
compares it to the saved output.
The optional history check also needs Git object `42a0081a4573d2d320bd493baf903daecf3cabcb`.
The live and emit modes read the working tree. Both verify the selected bodies and redo the
join. The live command prints changes without writing. The static command needs no Git history.

```sh
p=research/work-items/RE-007-i3920-dex-ownership-review
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --history --self-test
python3 -B "$p/verify.py" --static
python3 -B "$p/verify.py" --live --self-test
python3 -B "$p/verify.py" --emit work/i3920-review --self-test
diff -u "$p/summary.json" work/i3920-review/summary.json
```

The last command displays drift and exits 1 when the totals change. Keep the historical
packet and its counterexamples intact when comparing to a new snapshot. A deliberate refresh
requires reviewing the new assignments and updating the `REVIEW` pin, tables, log and manifest.

## Historical reconciliation

[baseline.tsv](baseline.tsv) selects the 116 already compared FDEs from the original
[393-row list](../RE-007-node115-dex-registry-closure/records.json). The other 277 split exactly
as in the issue. [legacy.tsv](legacy.tsv) is a separate set of the 476 first-party DEX windows
at the issue revision, 484,274 bytes with 190 raw-equal bodies. Both projections are checked
against the same SHA-256-pinned historical coverage blob by `--history`. The 476 now divide into
391 DEX, 44 action-wire, 34 exchange, 6 info-api and 1 risk. Their original IDs and VA ranges
survive in the projection even when a current registration has a new ID.

| Original group | FDEs | Bytes | Currently registered anywhere | Currently DEX first-party | Absent from prior inventory |
|---|---:|---:|---:|---:|---:|
| Already compared | 116 | 62,162 | 116 | 83 | 31 |
| Only DEX first-party Locations | 134 | 291,760 | 31 | 19 | 0 |
| Other first-party Locations too | 143 | 838,111 | 4 | 3 | 62 |

[inventory.tsv](inventory.tsv) deduplicates 1,409 FDE starts. It joins both historical lists, the
1,236 machine rows of the [previous inventory](../RE-007-node115-dex-registry-function-inventory/inventory.json),
all live DEX windows, reviewed entries and the batch 9 probes. It separates previous decisions,
RE-001 leads, registered ownership and the present review. Source paths can be inlined.
Neither a path nor adjacency gives first-party comparison credit.

## Missing operations and boundary decisions

The following four operations add 5,771 bytes to the prior candidate set. [inbound.tsv](inbound.tsv)
keeps the instruction addresses, caller FDE starts and resolved slots. [anchors.tsv](anchors.tsv)
keeps bounded string prefixes loaded by decoded instructions. Rust names describe inferred roles.

| FDE start | Bytes | Positive evidence |
|---|---:|---|
| `0x4469de0` | 2,681 | Six calls via `0x64e7c28`, including `0x2c46d22`. The creation body loads the DEX limit, unsupported collateral and duplicate-name errors. See [creation](../RE-007-i3920-dex-creation-success/README.md). |
| `0x45294a0` | 260 | Three calls via `0x64e7c50`. The Main-row refusal and exhausted reserve messages belong to the [reserve admission check](../RE-007-i3920-register-asset-handler/README.md). |
| `0x448cad0` | 634 | Raw 11 callers at `0x2c4a7ef`, `0x55afbcd` and `0x55b58cd` use slot `0x64e7c68`. The [row apply step](../RE-010-node115-set-sub-deployers-action/README.md) calls the change loop at `0x448cb46`. |
| `0x469e2e0` | 2,196 | Only one observed caller, the row apply step. The [change loop](../RE-010-node115-sub-deployer-table-insert/README.md) rejects the deployer, repeated entries and excess sub-deployers. Its alloc Location alone obscures the operation. |

The creation path crosses into `0x447edf0` and `0x44d9510` through distinct slots. The first
has risk evidence. The second remains unassigned here. The asset apply step `0x446bf60` is
registered to risk, with a metadata edge to `0x3c42130`. The 822-byte `0x448cd50` sits next to
the row apply step but has three different callers and slot `0x64e7c98`. Keep it unassigned.
The large [HIP-3 dispatchers](../RE-001-i11362-w12-deploy-dispatch-owner/README.md) orchestrate exchange
actions. Their calls through registry slots do not transfer the entire dispatcher to DEX.

The previous five open entries have separate evidence. `0x1c31270`, `0x1e14ba0` and `0x4ae7bd0`
each load the limits, schema and HIP-3 backstop field names. `0x3c48b40` is reached by
`0x2c54de0`, `0x55c7640` and `0x55c78a0` and checks deployer fee share, decimals and tokens.
Some checks may serve multiple deployment paths. `0x23e6390` is the second book constructor.

## Shared functions and ownership disagreements

[shared.tsv](shared.tsv) gives one work allocation per historical shared row. Of 143, three
820-byte tracker calls at `0x2753b90`, `0x5aed910` and `0x5aedc50` already count toward DEX.
`0x57caf30` is registered to orderbook. The other 139 are unregistered. Including those four,
the working split is exchange 42, assets 30, action-dispatch 29, orderbook 24, risk 6,
node-runtime 3, DEX 3, abci 2, and one each for action-wire, evm, foundation and info-api.

- The six largest go to exchange. `0x54a9c70`, `0x54b66b0` and `0x2bdf8f0` each load five
  `exchange/begin_block.rs` Locations. `0x28cd7a0`, `0x538cd30` and `0x5397b50` load
  `action/vote_global.rs`, spot metadata and quantity Locations, and have global vote callers.
- For the three bodies without observed direct callers, the relocated table at `0x646e4e0`
  binds `0x38e06a0`, `0x38e5070` and `0x38e2e10` to read precompiles `0x0802`, `0x080a`
  and `0x080f`. This recovers the shared middle entry alongside the two DEX-only leads.
  See [routing](../RE-011-i3918-precompile-routing/README.md).
- For #3918, `0x4bf7ee0` references `state2`, `latest_block2`, `is_initialized` and
  `l1_to_evm_native_token_queue`. Its call at `0x4bf8141` resolves to `0x4aeb2f0`.
  Both reader bodies independently replay as [EVM](../RE-011-evm-hyper-rmp-33b8530/README.md).
- A registered owner takes precedence for accounting. Review decisions include seven explicit
  conflicts in `SPECIFIC`, including `0x2a88650` with three quantity Locations alongside the
  clearinghouse lookup. For the remaining shared rows, a single prior caller component or a
  first-party RE-001 lead supplies the allocation. For mixed caller lists, use the exchange
  implementation path first, then book evidence or a sole observed registered orderbook caller
  component, then clearinghouse risk code, finally an assets-only foreign path. The allocations
  guide review. Original lexical symbols remain unknown. [locations.tsv](locations.tsv)
  and the uncollapsed prior caller lists retain contrary evidence.

Thirteen first-party DEX registrations lie outside the previous set. The three PerpDex writers
and two deployer name checks fit DEX operations. Six [MedianStreamTracker readers](../RE-002-node115-config-median-user-state-readers/README.md)
have foundation or exchange callers. Two [freeze-height checks](../RE-011-i3917-freeze-height-10e8/README.md)
are assigned by inlined caller Locations while their third layout `0x54c9b80` belongs to bridge.
The three earlier tag-52 wrappers call `Vault::modify` at `0x44ad030`. The `conflict` rows flag
these eleven registered DEX windows for review while preserving their current component.

## Byte comparison and controls

[replay.tsv](replay.tsv) contains the 1,062 selected registered rows, with source and target
digests, shard, raw equality count, field bytes and remaining differing offsets. [summary.json](summary.json)
separates the 579 first-party bodies (689,749 bytes, 649,384 equal before masking, 144 raw,
434 relocation-only and one mismatch) from 133 dependencies (72,619 bytes, 6 raw and 127
relocation-only). The script reads each current shard, rejects duplicate IDs and overlapping intervals,
authenticates 451 selected evidence files, verifies exact FDE extents and replays compiler fields
with `tools/byte_progress.py`. Its mask includes only recorded supported relocation fields and
validated ABI relaxations. Extent mismatches, if present, remain unaligned. It never adds a mask
from target differences.

Both 525-byte price setters at `0x2bf2a60` and `0x54cf1b0` qualify. The registered 477-byte
candidate at `0x38cca40` still differs at 29 non-field offsets. The separate
[pair A](../RE-007-node115-i3920-pair-a/README.md) compiler body independently matches that
address and `0x23e6390` outside fields (875/954 raw, 868/868 non-field bytes). It receives no
additional credit here. A replacement must occupy the same first interval exactly once.

[batch9.tsv](batch9.tsv) extracts both E8 targets from each of 17 decoded foundation visitors.
Call instructions begin at offsets 158 and 269. The four-byte relocation fields begin at 159
and 270. All 17 visitors, 17 distinct element decoders and 17 builders qualify. The former gap
`0x27f4580 → 0x19b9640` is covered by the [p02 decoder census](../RE-008-node115-vendored-p02-decoders/census.json)
at window 55, a tuple visitor compiled for `NodeIp, u64`. The [earlier attribution](../RE-007-node115-dex-registry-decode9-attribution/README.md)
predates this comparison. Stand-in tuple names describe the compiler inputs. The three
field readers at `0x2bac580`, `0x44643f0` and `0x5479010` use one compiler body and all
count under DEX. The [second-host rebuild](../RE-007-node115-dex-registry-batch9-rebuild/README.md)
remains separate evidence.

[offline.log](offline.log) captures the strict historical and byte replay. The 94 controls
reject four missing operation sites, 34 redirects to other valid callees that still pass
a mask-only comparison, 34 removed call fields, 17 non-field mutations and five changes to
interval, source, target or owner evidence. [linux-static.log](linux-static.log) records a
second Linux x86-64 run of the ELF checks. It produced the same anchor, caller and Location
table digests before the 476-row Git projection was added. Linux did not run the shard replay.

## Live update check

[live-4a1a77d.log](live-4a1a77d.log) records a second comparison at
`4a1a77dadc0cb11790c5c8bbf0b617ab58c0797d`. The diff catches a new 4,602-byte
`MedianStreamTracker` JSON reader at `0x40d4800`, also flagged for an ownership review.
That tree has 580 DEX first-party windows, 694,351 bytes, 144 raw-equal bodies,
435 relocation-only bodies and the same constructor mismatch. All four new operations
remain open in that snapshot.

## Search limits

[screen.tsv](screen.tsv) separately lists 200 distinct leads from three overlapping searches.
31 unregistered FDEs sit between two first-party DEX registrations, 133 starts occur as
hexadecimal references in Rust sources and tests under the five declared implementation paths,
and 42 of the 1,499 distinct outbound FDE starts from registered DEX code were open. There
are 27 unregistered leads outside the primary union. These include exchange handlers and
library helpers. Neither adjacency nor a source comment decides them.

The instruction scans recognize RIP-relative 64-bit LEA Location references, E8/E9 direct
transfers and FF15/FF25 RIP slots resolved by RELATIVE relocations. They check instruction
boundaries by linear decode from each candidate FDE start. This leaves register calls,
computed branches, data tables beyond the selected slots, non-FDE code and split functions
incompletely covered. There are 903 unclassified outbound sites at this snapshot. Body
agreement outside recorded fields cannot establish linked call semantics, data identity,
cleanup behavior, or equivalence of the integrated node.
