# RE-002 #3929 · Tower 0.4.13 Oneshot on Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet adds a static verifier, its log, the upstream source file and MIT
license, this report and a relative checksum manifest. No gate changes.

## Source and caller

The vendor inventory and build provenance agree on a single
`z_vendor/tower-0.4.13/src/util/oneshot.rs` at prefix offset 0x44dac4.
Two R_X86_64_RELATIVE addends identify the full path. The locations
93:49 and 101:36 point precisely to expect and panic! in the included
[public crate](https://static.crates.io/crates/tower/tower-0.4.13.crate).
The archive matches both the inventory checksum and the std-vendor sv1
lock. Its src/util/oneshot.rs and LICENSE are preserved verbatim.

Replay uses the retained rustc 1.95.0 sv1 ThinLTO object section from
wave2 record 441, CGU 14, with opt-level 3 and overflow checks in the
harness. Record 435 in that CGU names a BoxCloneService state with
Hyper Body requests and Infallible errors. These pins and the two
locations support public-source compatibility. Local Tower edits, the
node lock, release flags and any private Hyper changes remain unknown.
No new compilation or captured execution was used.

The verifier decodes indexed .eh_frame starts and ranges, checks local
jump boundaries and follows the poll FDE augmentation to the LSDA.
Axum RouteFuture calls poll at 0x2b713db and tests result word 3.
Poll and its registered State destructor both subtract three and clamp
unsigned underflow to zero. The corresponding source interpretation is
NotReady for words 0 through 3, Called for 4 and Done for 5. In the first
arm, service slot +24 tests readiness. The code exchanges the request
word for 3, guards against an old 3, then calls slot +32. It installs
word 4 and two future words before polling slot +24 in the same invocation.
Both future poll sites share the pending result 3 and ready path.

## Replacement during cleanup

The LSDA at 0x289ae0 covers each State drop call with its preceding
argument setup. If the first drop unwinds, 0x2e496bb still installs
word 4 and the same r12/r15 pair as the normal path before resuming.
If the second drop unwinds, 0x2e496d5 installs word 5, passes the saved
stack response to drop glue and resumes. Both resume calls reach the
same PLT entry. The response drop has its own action 1 landing pad
at 0x2e496ef. These are static cleanup paths for lines 94 and 98.
Dynamic dispatch targets, actual exceptions and private handlers remain open.

## Coordinator candidate

For node115-w2-thinlto-2e494b0 the original 529/581 becomes 553/581
in thinlto-external-slots-link. Every remaining difference lies in seven
four-byte fields. Compare S + A - P without modifying either body.
No masks. The unique registered Tower State drop predicts PLT32 offsets
206 and 372. The two unique locations predict PC32 offsets 483 and 508.
The messages occur individually five and four times in poll branch order.
Assuming adjacent storage in source order gives one pair, predicting
PC32 offsets 476 and 501. This yields 569/581 before adjacency and
577/581 with it. These are conditional bindings inferred from semantics
and disjoint data, since census relocations lack per-field symbol names.
The adjacency hypothesis was informed by inspection of this target.

Four registered Response drop candidates share the same symbol. Only
0x2de29f0 agrees at +563 when compared to the target operand. Leave those
four bytes unresolved for independent placement. State drop itself remains
368/378 and that Response drop 229/239 in the catalogue. No new function
coverage or independent whole-body match is claimed.

## Evidence

Change types: non-ui

Test results: Base f7af0efa5b74dcab057d07570eaa72276c5af13e, Linux AMD64,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.32. `make doctor` passed.
`make verify` failed before changes on a packet digest mismatch for
`../../../tools/node115_lu_bintableinit_caller_6sites.py`. Isolated replay
and both negative controls passed. Full suite deferred to integration.

Proof of change: Run from repository root with the #115 FDE index present.

```sh
set -eo pipefail
p=research/work-items/RE-002-node115-dep-vendored-crates-tower-0-4-13-proof
python3 "$p/verify.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [Offline comparison](offline.log) includes compiler bytes,
relocation tuples, expected and observed fields, rejected LSDA corruption
and swapped coordinates. Archive validation also passed using
`python3 "$p/verify.py" work/twr/tower.crate` with the pinned download.
