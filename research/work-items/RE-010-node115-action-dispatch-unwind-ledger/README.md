# RE-010: unwind status of the registered action-dispatch windows (node 115)

- Component: action-dispatch. Issues: #3924 (identity gate item: exception cleanup), #11364 (unwind records).
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only.
- Claim status: measurement. collect.py compares unwind records of objects compiled by the lane packets; nothing is registered.

## Method

[ledger.py](ledger.py) takes every window of component action-dispatch in the registry (research/byte-windows.json and
its shards, dependency-tagged ones included) and looks its start up in four sources, each a compiled unwind record
(CIE, call frame program, LSDA) compared with the node's:

- [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md) results.tsv: the bulk survey
  (equal, padding, call-site-ranges). Its open.tsv gives the reason for windows it has no rebuilt function for.
- [RE-010-node115-dispatch-unwind](../RE-010-node115-dispatch-unwind/README.md) records.json: 105 FDEs; start and end
  must both match the window.
- [RE-010-node115-wrapper-unwind](../RE-010-node115-wrapper-unwind/README.md) frames.json: 180 wrapper frames,
  equal or padding.
- [objects.tsv](objects.tsv), written by [collect.py](collect.py): for the 78 packets in [packets.txt](packets.txt)
  (open action-dispatch packets whose verify.py, or the script the line names, such as census.py, compiles in a
  temporary directory), collect.py runs that script with
  its rebuild flag (never --write; packets that call another packet's main() take that one's --rebuild), keeps the directory, copies every ELF relocatable object out of it and passes them
  to the survey's own compare.py (Ledger.add_objects, a separate ledger in work/action-dispatch-unwind). That code
  binds a compiled function only where its body equals a registered window outside relocation fields, then compares
  the records. objects.tsv keeps the best candidate per action-dispatch window (equal, then padding, then the rest).

When several sources hold a window, the best result is kept. Padding means four extra trailing DW_CFA_nop bytes on
one side only; everything else is equal. [ledger.tsv](ledger.tsv) lists every window; [summary.json](summary.json)
holds the totals. Without --refresh ledger.py re-derives ledger.tsv for its own window list and fails on any change;
it reports registry windows added or removed since, without failing.

## Observations ([offline.log](offline.log))

| Status | Windows | Text bytes |
| --- | ---: | ---: |
| Unwind record equal | 639 | 645,017 |
| Equal except end-of-object padding | 30 | 21,826 |
| Compared, differs (call-site-ranges 1, cfa-and-table 2) | 3 | 9,625 |
| No compared unwind record | 61 | 20,287 |
| **All action-dispatch windows** | **733** | **696,755** |

Equal or padding by source: bulk survey 46 windows (37,726 B), dispatch-unwind 83 (113,559 B; of its other 22 records,
20 are equal in the survey too and 2 are windows of other components now), wrapper-unwind 180 (371,988 B, 5 padding),
collect.py 363 (153,195 B, from 60 of the 78 packets).

The 3 differing windows are router copies: timed-second 0x55faa80 (call-site-ranges) and the outer routers 0x54a2f90 /
0x54a3a00 (cfa-and-table). Their only compiled candidate is the roots::dispatch probe of
[RE-010-node115-dispatch-switches](../RE-010-node115-dispatch-switches/README.md), a model of the routers whose text
matches outside relocations but whose cleanup is not the node's. The sibling routers 0x2bda7c0 / 0x2bdbaa0 / 0x55f99b0
get the same differing candidate from that probe and an equal record from dispatch-unwind or the survey.

Open: 57 windows (18,468 B) whose packet no source built (not-built in the survey and not in packets.txt, mostly
packets that fill relocation fields from #115 or reuse a body compiled elsewhere, such as relocations-wave1), and 4
(1,819 B) that the survey does not list and no listed packet compiles (no-record: 0x2cfe960 l1-direct-link,
0x557dbc0 recording-endpoints, 0x58c1ac0 evm-keys-recording, 0x59d9bb0 recording-spot-keys).

2026-12-19 extension: 22 packets built by census.py were added (20 with their default run, state-reply-fields and
success-data-fields with --build into work/action-dispatch-unwind/keep/target). They closed 74 of the 78 no-record
windows (72 equal, 2 padding), and 3 padding windows became equal with a candidate from nested-group-selection (see
the last sections of offline.log). state-reply-fields and success-data-fields exit 1 on their own census.json check:
the regenerated census differs from the committed one only in mangled symbol hashes (bodies.bin is equal and every
compared byte count is unchanged), so their windows still reproduce; the unwind comparison binds by body equality.

Separate finding from the collect.py run (each verifier's raw log goes to work/action-dispatch-unwind/logs; exit codes
are in offline.log): 10 verifiers exit non-zero under their rebuild flag on this host: evm-handlers, user-abstraction,
signer-and-transfer-handlers, single-order-handlers, empty-key-handlers and fallible-handlers (records.json differs:
rerun with --write, each diff touches only the .llvm.<N> suffix of ThinLTO-local symbol names, 8 to 44 lines, no
bytes), dispatch-low-vault-scope (packet drift: the rebuilt binary links the function 48 B lower, so relocation
fields, jump slot and callee hashes move; its own result is unchanged, raw 115 / 129 and non-relocation 113 / 113),
delayed-action-rmp-serialize (ambiguous or missing instance), and dispatch-high-system-spot-send and
dispatch-high-spot-send-drop (offline cargo build fails on this host). The
objects they compiled before failing are used as they are; the survey binds them by body equality only, so a failed
packet check cannot make a record equal.

## Inference and next step

The only differing records come from a model probe, so no real action-dispatch function is known to differ. The 61
open windows were never compared; they are not evidence of a difference. Next: give the open relocation-placement
windows a compiled source (the packet that compiled each body), and check the
six failing rebuilds other than the four symbol-suffix ones.

## Reproduce

    python3 research/work-items/RE-010-node115-action-dispatch-unwind-ledger/ledger.py            # check ledger.tsv
    python3 research/work-items/RE-010-node115-action-dispatch-unwind-ledger/ledger.py --refresh  # rewrite from registry
    python3 research/work-items/RE-010-node115-action-dispatch-unwind-ledger/collect.py           # compile, compare, objects.tsv (then --refresh)
    make fde-index                                                                                # event-unwind needs it
    python3 tools/run_tests.py --only tests/test_action_dispatch_unwind_ledger_115.py
