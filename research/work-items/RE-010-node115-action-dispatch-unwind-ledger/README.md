# RE-010: unwind status of the registered action-dispatch windows (node 115)

- Component: action-dispatch. Issues: #3924 (identity gate item: exception cleanup), #11364 (unwind records).
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only.
- Claim status: measurement. collect.py compares unwind records of objects compiled by the lane packets; nothing is registered.

## Snapshot at 16fed025d6

The registry now contains 838 action-dispatch windows spanning 845,203
text bytes. Relative to the 792-window ledger it adds 52 starts, removes
six and changes the identifier of the pending transaction check. The
order iterator at 0x27881a0 now belongs to Foundation. Staking owns the
720-byte handler copy at 0x55f3d50.

| Verdict | Windows | Text bytes |
| --- | ---: | ---: |
| Equal | 771 | 764,380 |
| Alignment padding | 56 | 55,855 |
| No record | 11 | 24,968 |

On this same 838-window set, the prior derivation left 53 windows without
records. The additional comparisons resolve 42 covering 80,687 text bytes.
Thirty-one are equal. Ten have extra alignment bytes on the compiler side
and one on the node side.
These are code extents associated with the records, not new code matches.

The [new check](ledger.py) reads saved objects from the AD23 packets and
the [pending transaction check](../RE-010-node115-pending-evm-tx-check/).
It checks the pinned node digest, FDE range, both body hashes and every
code byte outside the reported relocation fields. It compares the compiler
frame to the node directly, including the CIE, CFA, personality, exception
table and types. The pending check has no exception table. Its saved CFI
omits the zero augmentation length byte, which is checked separately.

The name parser at 0x44b7020 uses the [two-build owner
record](../RE-005-i3912-asset-neighbors/owners-offline.log). Its extractor
checks the three relocation symbols. The ledger compares the code outside
the 33 recorded relocation fields and places the three
frame references plus the backward CIE distance. The 32-byte CIE,
84-byte FDE and 48-byte exception table, including two alignment bytes,
match the node. The two neighboring functions have unequal extents and
are excluded.

Sixteen records come from recompiling the two early waves, the L1Map fold,
three governance handlers, one rate vote, three spot deploy handlers and
the deposit credit handler with
Rust 1.95.0 for x86_64-unknown-linux-gnu. The extractor checks the symbol,
raw body and relocation offsets, kinds and addends against each original
packet before saving the six compiler frame fields. The ThinLTO harnesses
use the repository allocator ABI and stop before linking. Governance
uses four codegen units for 0x2484830 and two for the other copies.
A four-unit build at 0x59daa80 has the right length but differs on 558
fixed bytes and fails the body check.

The spot and deposit builds use vendored IndexMap 2.7.1 and 2.10.0,
respectively, with equivalent 1.0.3. Spot uses the tracked hashbrown 0.15.2
instead of the lockfile's 0.15.5. Deposit uses 0.15.4. The comparison
requires the same raw bodies and relocation fields as the saved builds.

The 2,864-byte spot copies appear in opposite order in the two frame
sections. At 0x5439240 the node FDE is 84 bytes and the compiler FDE is 88.
At 0x5439d70 the node FDE is 88 bytes and the compiler FDE is 84. In both
cases the extra four bytes are trailing DW_CFA_nop instructions. Across
the 56 padding windows only 0x5439d70 has node-side padding.
[padding.py](padding.py) checks the address as well as reporting the counts.

To reproduce from this directory with the target installed, run

```sh
python3 -B wave_frames.py | cmp wave_frames.json -
```

The offline ledger reads the saved frames without invoking Rust.
These comparisons establish neither linker placement nor full acceptance.

[Refresh log](refresh.log) records the result. The existing offline log
and the measurements below describe earlier snapshots.

## Method

[ledger.py](ledger.py) takes every window of component action-dispatch in the registry (research/byte-windows.json and
its shards, dependency-tagged ones included) and looks its start up in the following sources, each a compiled unwind record
(CIE, call frame program, LSDA) compared with the node's:

- [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md) results.tsv: the bulk survey
  (equal, padding, call-site-ranges). Its open.tsv gives the reason for windows it has no rebuilt function for.
- [RE-010-node115-dispatch-unwind](../RE-010-node115-dispatch-unwind/README.md) records.json: 105 FDEs; start and end
  must both match the window.
- [RE-010-node115-wrapper-unwind](../RE-010-node115-wrapper-unwind/README.md) frames.json: 180 wrapper frames,
  equal or padding.
- Frame pairs kept by a packet's own verifier (FRAMES in ledger.py: residual-spot-product, cancel-oid-conversion,
  evm-action-product, liquidation-drop, recording-endpoints, link-admission-pair, router-cleanup-ranges and dispatch-handler-frames): records with compiled_frame and
  target_frame, read from the independent linked harness or relocatable object and the node. Equal when the fields of
  tools/unwind_compare_115.py (range, CFA program, CIE, personality, LSDA, types) are equal; padding as below.
- [Joint range predicates](../RE-010-i3924-range-endpoints/joint.json) provide the frame of
  0x4200d90. Its joint.py checks the four linked records including all padding against the target.
- [objects.tsv](objects.tsv), written by [collect.py](collect.py): for the 96 packets in [packets.txt](packets.txt)
  (open action-dispatch packets whose verify.py, or the script the line names, such as census.py, compiles in a
  temporary directory), collect.py runs that script with
  its rebuild flag (never --write; packets that call another packet's main() take that one's --rebuild), keeps the directory, copies every ELF relocatable object out of it and passes them
  to the survey's own compare.py (Ledger.add_objects, a separate ledger in work/action-dispatch-unwind). That code
  binds a compiled function only where its body equals a registered window outside relocation fields, then compares
  the records. objects.tsv keeps the best candidate per action-dispatch window (equal, then padding, then the rest).
  A line with +save-temps (not passed to the script) puts a rustc shim first on PATH and sets RUSTC_WRAPPER, both
  adding -Csave-temps, for verifiers that link an executable and so leave no relocatable object; -Csave-temps keeps
  the codegen objects (after ThinLTO too) and does not change code generation. A packet whose objects directory is
  empty is rebuilt, and objects collected after the last ledger save are compared again.

When several sources hold a window, the best result is kept. Padding means four extra trailing DW_CFA_nop bytes on
one side only; everything else is equal. [ledger.tsv](ledger.tsv) lists every window; [summary.json](summary.json)
holds the totals. Without --refresh ledger.py re-derives ledger.tsv for its own window list and fails on any change;
it reports registry windows added or removed since, without failing.

## Earlier 792-window snapshot ([offline.log](offline.log))

| Status | Windows | Text bytes |
| --- | ---: | ---: |
| Unwind record equal | 744 | 708,504 |
| Equal except end-of-object padding | 46 | 34,772 |
| Other differences | 0 | 0 |
| No compared unwind record | 2 | 1,805 |
| **All registered action-dispatch windows including dependencies** | **792** | **745,081** |

Third 2026-12-24 refresh (last section of offline.log): 15 windows registered since. Eight packet lines added to
packets.txt; fixed-work.sh runs verifiers that compile into a fixed directory (send-asset-prepare, venue-deactivate,
kind-lists-l1map-extend, bs58 decode_with) and copies their objects out. Equal: 0x231aec0, 0x231d1c0 (RE-027),
0x231cae0 (RE-028), 0x2c36330 / 0x557cfa0 / 0x557d3e0 (send-asset-prepare), 0x2c5f650 (venue-deactivate),
0x2cf9c20 / 0x4d52900 (kind-lists), 0x3d9e6a0 (bs58, vendored-crates tag). Compiled-side padding only (padding.py):
0x23659e0 / 0x5b89cf0 (l1map-values-collect) and 0x54ee070 / 0x54ee690 (deposit-credit-apply). Open: 0x27881a0
(registered after this collection) and 0x4210fa0. Two reproducibility notes from the collection logs, both outside
this packet: RE-027 / RE-028 verify.py --build fails its committed bodies.bin check here (26 differing bytes, all in
rel32 call fields of the linked build, plus symbol hashes), and RE-010-node115-deposit-credit-apply --rebuild fails
'records.json differs'; their default checks pass, and their objects still bind and give the records above.
The committed catalogue lagged the registry, so make catalogue was run locally before collect.py (not committed).

Second 2026-12-24 refresh: 0x277eab0 (Action drop-glue copy, 4,160 B, equal) left action-dispatch for action-wire
(RE-010-node115-action-dispatch-owner-corrections, fourth correction), so 777 windows remain.

2026-12-24 extension (last section of offline.log): three windows registered since the last refresh are equal, from
objects of their own packets (packets.txt): 0x25e3c50 net child groups (RE-010-node115-net-child-vault-groups census.py),
0x36c3030 delay selector (RE-010-node115-dispatch-delay-selector check.py) and 0x421e240 maxFeeRate reader
(RE-001-node115-foundation-p07-decimal-pct build.sh).

Second 2026-12-23 extension (last section of offline.log): two wrapper scripts here,
[pdi-refresh.sh](pdi-refresh.sh) and [action-drop.sh](action-drop.sh), build the source packets of the three dcopies with
the commands of their READMEs; their objects give equal records for 0x277eab0 (body of 0x26aede0) and 0x55883a0 /
0x5588670 (body of 0x2a88380). Five windows registered meanwhile: two-map-wrapper copies 0x55be990 / 0x55bec50 and the
display removals 0x4ddd750 / 0x51d7a30 (RE-010-node115-i3924-step2-a objects) are equal. 0x4210fa0 (pending guard,
RE-010-node115-i3924-step2-b) stays open: the catalogue does not mark it relocation-qualified, so compare.py does not bind
it. Two limits of the survey code apply to any rerun: compare.py takes windows from the generated
research/catalogue/byte-coverage.json (regenerate it locally with make catalogue, do not commit it), and its pickle keeps a
seen set of compiled bodies, so copies registered after their body was compared bind only with a fresh
work/action-dispatch-unwind/ledger.pickle.

2026-12-23 extension (last section of offline.log): the registry had 21 action-dispatch windows more and one fewer
(0x2d55d30, now owned elsewhere) than ledger.tsv. collect.py gained --packets: it collects and compares only the named
packets.txt lines and merges the result into the committed objects.tsv (a committed row is replaced only by a better
result), so the 96 earlier packets need not be rebuilt. Nine packets were added to packets.txt. Of the 21 windows, 13
have an equal record (0x285c300, 0x50a4f80, 0x50a53b0, 0x2c697a0, 0x55f52d0, 0x55f56a0, 0x2ceb570, 0x2c506f0,
0x41d5c40, 0x3d4f490, 0x2c32660, 0x5575080, 0x5575380) and five differ only by trailing CFA nops (agent_send_asset
0x2c33240, 0x5576840, 0x5576c90; cdeposit rate gate 0x55fbc70, 0x55fbfe0). The three dcopies 0x277eab0 (body of
action-wire 0x26aede0) and 0x55883a0 / 0x5588670 (body of dex-registry 0x2a88380) are open: their source packets
(RE-005-node115-action-drop-partitions, RE-007-i3920-pdi-refresh) build through external dependency and object
directories that collect.py does not provide yet. Two packet checks fail inside collect.py and their objects were still
compared, because binding needs a body equal to the registered window outside relocation fields:
RE-026-i3924-two-map-wrapper --build prints FAIL: committed records.json (also outside collect.py on this main), and
RE-006-node115-indexed-item-step --rebuild prints rebuild differs for 0x2c32660 under the -Csave-temps shim.

At `f43d954ab3a8ef2b46ae7274ebef8d4aa866a83e` all 750 windows have a comparison.
The [router cleanup experiment](../RE-010-node115-router-cleanup-ranges/) reproduces the
three differing baseline records for 0x54a2f90, 0x54a3a00 and 0x55faa80. Checked
subtraction restores the protected ranges. A different object layout also reproduces
the outer padding. The original differing candidates remain in objects.tsv.

The [handler replay](../RE-010-node115-dispatch-handler-frames/) measures the earlier
21 open windows, four L1 map collectors and the journal writer. Of those 26, 22 are
equal and four have only trailing CFA nops. At 0x4200d90 the standalone range
predicate has four extra nops. In the four-function link its frame matches.
That link has two remaining operand differences in this predicate, so its frame
result is independent of the raw text result in the standalone link.

## Earlier measurements

2026-12-22 extension (last sections of offline.log): 13 packets added to packets.txt (token-selectors, cancel-wrappers,
fee-trial-sub-account and text-amount-handler with --rebuild; dispatch-low-asset-scopes, -spot-keys, -evm-keys,
-endpoint-keys, -group-router, evm-keys-recording-58c1ac0 and recording-spot-keys with --rebuild +save-temps;
recording-endpoints census.py and dispatch-admission/freeze), +save-temps on gossip-bid-validate,
dispatch-high-system-spot-send, -spot-user, -preflight-drop, -spot-send-drop and recording-key-pair, and the frame-pair
source. Against the 2026-12-19 ledger: 44 open windows now have an equal (40, 12,350 B) or padding-only (4, 1,271 B)
record and one padding window became equal (486 B). The registry moved 0x283c9b0 to action-wire and added 4 windows
since (0x2c76380, 0x4d8e0a0, 0x55f3d50, 0x59227c0), all open.

Later on 2026-12-22: packets.txt gained RE-010-node115-m-action-dispatch-a (replay.py), whose display core now
matches outside relocation fields; its object gives an equal record for 0x2c76380 and the new copies 0x560d850 and
0x560d4f0 (3 windows, 2,580 B). collect.py now also runs a packet shell script (rebuild.sh, build.sh) with bash and a
build directory inside the kept directory. Added for windows registered later the same day: hash32-parse-44daf80
(--rebuild), i3912-agent-name-trim and i3925-p01-delayed-owned-data (rebuild.sh), l1map-keys-collect (build.sh). They
give equal records for 0x44daf80, 0x44b6f90, 0x4e0c590, 0x23810d0 and 0x5b97c30. RE-001-i3917-action-dispatch-error-vec
(verify.py --build) binds 900 functions but not 0x420cba0, so it is not listed.

The previous 744-window snapshot left 21 windows open (10,611 B). 16 not-built (5,962 B): relocations-wave1 and peer-relocations placements whose body was
compiled elsewhere (0x1506710, 0x5349d90, 0x5349ec0, 0x55e8d30), linked-dispatch referrer inners (0x23853b0,
0x285c730, 0x532ec80, 0x5342cd0), five dispatch-low-asset-scopes bodies and the group router 0x2bdb920 (their builds
bind other functions, not these), multisig-layout 0x41d5cb0 and system-spot-send 0x5869130. 5 no-record (4,649 B):
0x2cfe960 l1-direct-link, 0x4d8e0a0, 0x55f3d50, 0x59227c0, 0x420cba0.

Separate finding from the collect.py runs (the raw log of each verifier goes to work/action-dispatch-unwind/logs; exit
codes are in offline.log): verifiers that exit non-zero under their rebuild flag on this host include evm-handlers,
user-abstraction, signer-and-transfer-handlers, single-order-handlers, empty-key-handlers and fallible-handlers
(records.json differs only in the .llvm.<N> suffix of ThinLTO-local symbol names), dispatch-low-vault-scope and the
dispatch-low packets that reuse its check (packet drift: the rebuilt binary links functions at other addresses),
recording-endpoints (census.json drift; it compiled no relocatable object, so only its stored frame pair counts) and
dispatch-high-spot-send-drop. The objects they compiled before failing are used as they are; the survey binds them by
body equality only, so a failed packet check cannot make a record equal.

## Inference at the earlier snapshot

The registered-window set is smaller in scope than the complete handler and dependency graph.
[padding.py](padding.py) (offline.log) reads the node FDE of each of the 42 padding windows: none of them has the
four end-of-object DW_CFA_nop bytes, so in all 42 the extra nops are on the compiled side. The function ended its small
harness object there, while in #115 another FDE follows it in the same object. These records therefore say nothing
about #115 object boundaries; a harness that places one more function after each would remove them. The 42 padding
differences and the open 0x4210fa0 still matter for byte identity. A next check is to
compare object grouping for these copies while preserving the instruction and relocation
checks. No behavior, identity or overall progress gate is advanced.

## Reproduce

    python3 -B research/work-items/RE-010-node115-router-cleanup-ranges/replay.py
    python3 -B research/work-items/RE-010-node115-dispatch-handler-frames/replay.py
    python3 -B research/work-items/RE-010-i3924-range-endpoints/joint.py
    python3 research/work-items/RE-010-node115-action-dispatch-unwind-ledger/ledger.py            # check ledger.tsv
    python3 research/work-items/RE-010-node115-action-dispatch-unwind-ledger/ledger.py --refresh  # rewrite from registry
    python3 research/work-items/RE-010-node115-action-dispatch-unwind-ledger/collect.py           # compile, compare, objects.tsv (then --refresh)
    python3 research/work-items/RE-010-node115-action-dispatch-unwind-ledger/collect.py --packets NAME...  # only those lines, merged
    make fde-index                                                                                # event-unwind needs it
    python3 tools/run_tests.py --only tests/test_action_dispatch_unwind_ledger_115.py
