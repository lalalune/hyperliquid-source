# RE-010: unwind status of the registered action-dispatch windows (node 115)

- Component: action-dispatch. Issues: #3924 (identity gate item: exception cleanup), #11364 (unwind records).
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only.
- Claim status: measurement over committed evidence. It compares nothing itself and registers nothing.

## Method

[ledger.py](ledger.py) takes every window of component action-dispatch in the registry (research/byte-windows.json and
its shards, dependency-tagged ones included) and looks its start up in three committed packets whose own verifiers
compare a compiled unwind record (CIE, call frame program, LSDA) with the node's:

- [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md) results.tsv: the bulk survey
  (equal, padding, call-site-ranges). Its open.tsv gives the reason for windows it has no rebuilt function for.
- [RE-010-node115-dispatch-unwind](../RE-010-node115-dispatch-unwind/README.md) records.json: 105 FDEs; start and end
  must both match the window.
- [RE-010-node115-wrapper-unwind](../RE-010-node115-wrapper-unwind/README.md) frames.json: 180 wrapper frames,
  equal or padding.

When several sources hold a window, the best result is kept (equal, then padding). Padding means four extra
trailing DW_CFA_nop bytes on one side only; everything else is equal. [ledger.tsv](ledger.tsv) lists every window;
[summary.json](summary.json) holds the totals. Without --refresh the script re-derives ledger.tsv for its own window
list and fails on any change; it reports registry windows added or removed since, without failing.

## Observations ([offline.log](offline.log))

| Status | Windows | Text bytes |
| --- | ---: | ---: |
| Unwind record equal | 304 | 512,587 |
| Equal except end-of-object padding | 5 | 10,686 |
| No compared unwind record | 424 | 173,482 |
| **All action-dispatch windows** | **733** | **696,755** |

Equal or padding by source: bulk survey 46 windows (37,726 B), dispatch-unwind 83 (113,559 B; of its other 22 records, 20
are equal in the survey too and 2 are windows of other components now), wrapper-unwind 180 (371,988 B, 5 of them
padding).

Open: 340 windows (124,718 B) whose packet the bulk survey never built (reason not-built), and 84 (48,764 B) that the
survey does not list (no-record: not one complete FDE in its input, or registered after its run). The largest open
packets are relocations-wave1 (53 windows), admission-keys-wave1 (23), exact-copy registration (19),
selection-collectors and asset-key-try-fold (15 each), nested-group-selection (14, no-record).

## Inference and next step

No action-dispatch window has a known unwind difference: none has the survey result call-site-ranges. The 424 open
windows are not evidence of a difference either; they were never compared. Many not-built packets fill relocation
fields from #115 or reuse a body compiled elsewhere, so their records have to come from the packet that compiled that
body. Next: build the open packets that hold their own sources with the survey's compare.py into a separate ledger
and hand it to the survey with --merge.

## Reproduce

    python3 research/work-items/RE-010-node115-action-dispatch-unwind-ledger/ledger.py            # check ledger.tsv
    python3 research/work-items/RE-010-node115-action-dispatch-unwind-ledger/ledger.py --refresh  # rewrite from registry
    python3 tools/run_tests.py --only tests/test_action_dispatch_unwind_ledger_115.py
