# RE-002 #11364 / #3928: unwind records of the staking function inventory (partial)

- Component: staking (issue #3928), unwind-record dimension (delivery area 4 of #3929, issue #11364)
- Target: Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Toolchain: rustc/cargo 1.95.0 (59807616e 2026-04-14), x86-64 Linux, offline, the harness crates and probes of
  the packets named in results.tsv (paths in offline.log)
- Claim status: observation (verdict per inventory row); no code window is registered, no gate changes.
  Staking identity remains open.
- Static only: the node is parsed, compiled objects are read, nothing is linked or run.

## Question

The function inventory (RE-008-i3928-staking-function-inventory-115, 731 counted rows since its 2026-12-25 rerun) fixes the staking
denominator. Identity needs the unwind data of those functions too. How many of the 731 have an .eh_frame
record (FDE, CIE, personality) and exception table equal to a compiled function, and what is open?

## Method

1. Join the 731 counted rows (sets A, B, C, M, P, T) with the bulk ledger
   RE-002-node115-unwind-comparison/results.tsv and its open.tsv, and with the supplement
   RE-002-i11364-build-variants/results.tsv.
2. For rows those files lack or leave open, collect the packets that registered them
   (research/byte-windows/*.json evidence paths) and compile their harness crates (one release build each,
   own profile) and single-file probes (opt-level 3, overflow checks) with the Ledger, build and rustc
   functions of RE-002-node115-unwind-comparison/compare.py, into a private ledger
   (work/staking-unwind/ledger.pickle, not committed). The binding rule is unchanged: a compiled function binds
   a window when its code equals the node outside its relocation fields over one complete FDE; records are
   compared by tools/unwind_compare_115.py (pointers resolved by what they name).
   RE-002-i3929-p12-trading-state-rematch has its harness in RE-002-node115-trading-state-encoders; that crate
   is built instead, also at codegen units 4, 12 and 32 (capture/builds.json), the layouts that packet names.
3. The packets whose code comes from multi-file builds (build.sh, census.py, verify.py --rebuild with their
   own rustc flags: thin LTO, other codegen-unit counts, cdylib, --extern crates) are built by their own
   commands, listed in capture/builds.json. capture/capture.py runs them at the root of a scratch git worktree
   of this checkout (so packet scripts write nowhere here) with capture/sitecustomize.py on PYTHONPATH: after
   every rustc or cargo subprocess it copies the new x86-64 relocatable objects of its working, -o, --out-dir
   and CARGO_TARGET_DIR folders, and the members of new rlib archives; objects below the worktree work/ folder are added too. All objects go to the
   same ledger under the same binding rule. A command that fails after compiling still contributes its
   objects (several packet checks stop on input drift after compiling); its exit code and last error line
   are kept (offline.log). A command that fails before compiling contributes nothing.
4. An exact copy (research/byte-windows/exact-copies.json label names its source) counts when its own node
   record has the same compared fields as its source and the source record is equal. No row needed this rule:
   the three open copies bound directly to compiled functions in the eleventh pass.

## Result (731 counted rows, thirteenth pass 2026-12-25)

| Source | Result | Rows |
| --- | --- | ---: |
| bulk ledger | equal | 391 |
| bulk ledger | padding (end-of-object DW_CFA_nop only) | 4 |
| build-variants supplement | equal | 31 |
| **this packet** | **equal** | **273** |
| this packet | padding | 29 |
| not a compared window over one complete FDE | - | 3 |

695 of 731 rows (1,079,638 of 1,121,965 code bytes) have an equal unwind record; 33 more (27,356 B) differ only
by end-of-object padding; no row differs otherwise. One row needed a build variant: 0x3c35fe0 (expire,
RE-008-node115-staking-identity-batch-21) has equal code but its first call-site range starts at +434 in #115
and at +466 in the probe build, because the probe stub for its callee 0x3689390 (Tracker::take, called at +453)
only calls black_box and LLVM marks it nounwind. capture/variant_b21.py gives the stub a panic path that never
runs; the code still compares 2893/2893 and the record is then equal (inference: 0x3689390 may unwind in #115).
Each this-packet equal row stores the compiled record digest, which equals the node record digest (results.tsv
columns node_record, compiled_record, harness, symbol).

Open (observation; 3 rows, 14,971 code bytes): 0x3c3c260, 0x3c3d480 and 0x4224b30. No registered window
covers them, so no compiled function has the same code and there is no record to compare. Each closes when its code
is matched over the complete FDE and the building packet is added to capture/builds.json.

Eighth pass (2026-12-23): the inventory lost 82 rows to action-wire (b7c336cb98 moved the action payload field
visitors); all 82 were bulk-equal. Twelve rows are new to the inventory: 4 equal from this packet's ledger, 1
bulk-equal, 5 without a compiled binding and 2 not compared over one FDE. The five rows that moved from M or C
into A keep their earlier results. The headline goes from 685 of 767 to 608 of 697 (685 - 82 + 5). Same
ledger, no new builds (offline.log, eighth pass).

Ninth pass (2026-12-23): capture/builds.json gains the four packets behind those five rows. 0x36c7110 and
0x36c74d0 bind in the RE-004-p15-validator-state-writer build, 0x4d97d30 and 0x4d98410 in the
RE-008-i3928-staking-proposal-writers-115 build, and 0x36908d0 in the epoch-vote build.sh, which builds.json
calls directly because that packet verify.py --rebuild builds in a temporary folder it deletes. All five are
equal: 613 of 697.

Tenth pass (2026-12-25): the inventory reran to 709 counted rows (RE-008-i3928-staking-function-inventory-115,
f78ed84fe1): 23 rows joined and 11 left. The ledger of the earlier passes is scratch and was gone, so this pass
builds a fresh ledger from 18 more builds.json entries only: the 10 packets behind the new rows and the 8
packets behind 9 rows that became complete-FDE windows since the ninth pass (0x3676a30, 0x3689390, 0x3c36ba0,
0x3c3b2b0, 0x3d5d540, 0x3d5dfb0, 0x4221ca0, 0x4351520, 0x5612de0). run.py --report now keeps an earlier
this-packet row (its committed compiled digest, harness and symbol) when the fresh ledger has no binding for it
or only a worse one (0x3c33f10 binds only as padding in the lock-and-debit build; its batch-18 equal record is
kept); --check still recomputes every node digest and rejects mutated records without a compiler. The 23 new
rows: 8 bulk equal, 14 equal from this pass, 0x36cab90 (snapshot step) padding. The 9 newly compared rows: 5
equal (0x3c36ba0, 0x3c3b2b0, 0x4221ca0, 0x4351520, 0x5612de0) and 4 padding (0x3676a30, 0x3689390, 0x3d5d540,
0x3d5dfb0). 0x4009ad0 (bulk open, not-built) binds equal in the RE-008-staking-json-newtype-readers build.
RE-008-i3928-retired-compact needs work/index/node-115-fde.tsv in the worktree (make fde-index; digest bb2dc2ed..
as its verify.py pins). Headline: 613 of 697 -> 635 of 709.

Eleventh pass (2026-12-25): 41 of the 45 rows the tenth pass left open are closed, 39 equal and 2 padding
(0x55feb90, 0x3dd9480). The ledger is fresh and holds only the builds of this pass (20 packets
added to capture/builds.json and one corrected); all other rows keep their committed results, as in the tenth pass.
- Rows listed before as 'placed bodies, no compiled harness': their code is compiled by other packets than the ones
  that registered them (staking-identity batches 1 to 7, 9, 10, 11 and 13, the two consensus byte-match packets,
  register-active-validator, the first-party serialize census and its wave 5). verify.py of those packets compiles.
- RE-008-staking-json-state: census.py needs three finished builds; its build.sh is called directly.
- RE-008-staking-byte-sequences: capture/byte_sequences.sh applies the patches of its README to the harness of
  RE-008-alt-global-votes and builds it.
- 0x3c37ae0 and the five map readers of CStaking (0x182ac30, 0x1d793e0, 0x2fb0a00, 0x3ef45b0, 0x48045b0) became
  complete windows since the tenth pass; their own packets are built.
- The lock files of the two map-reader packets name libc 0.2.192, which the build host does not have, and this pass
  downloads nothing. capture/libc_191.sh builds them with libc 0.2.191 in the scratch worktree. The harness still
  compiles to the code of all five node functions, which is what the ledger requires. verify.py of both packets then
  exits 1 ('0 different bodies'): the crate hash in the symbols is one character shorter in this build, so a
  back-reference in the name changes (NtB19_ for NtB1a_) and the name pattern in cases.json finds nothing. Their
  own checks are therefore not reproduced here; only the unwind records are.
- For 19 rows that were equal before, results.tsv now names another harness with the same verdict, because the
  report takes a binding from the current ledger first.
Headline: 635 of 709 -> 674 of 709.

Twelfth pass (2026-12-25): 0x422abf0 has a registered window now (RE-008-node115-staking-reward-distribution-identity)
and its record is equal. capture.py ran that packet only, with this checkout as WORKTREE because its verify.py
builds in a temporary folder. The ledger reads its windows from research/catalogue/byte-coverage.json, so
make catalogue must run after a window is registered and before capture.py. No other row changed.
Headline: 674 of 709 -> 675 of 709.

Thirteenth pass (2026-12-25): the inventory reran to 731 counted rows (5b26cdeaec): 23 rows joined and 0x3689390
(padding) left. Of the 23, 10 are equal in the bulk ledger, 10 are equal and 3 are padding (0x36c8780, 0x3be6f50,
0x55f4020) in seven builds that ran for this pass; six of them are new in capture/builds.json. Five of the equal
rows are exact copies (0x4152580, 0x4161ca0, 0x4161f60, 0x416bc40, 0x416d5b0); they bind directly to compiled
functions. No earlier verdict changed. Headline: 675 of 709 -> 695 of 731.

Fourteenth pass (2026-12-25, #3929): the inventory reran to 734 counted rows. `0x241d410`, `0x36c8a10` and `0x4159450` joined, and
`0x3c3c260`, `0x4224b30` and `0x422abf0` are registered now. No earlier verdict changed: 695 of 734 rows are equal and 33 differ only in
padding. Five rows are complete compared windows whose compiled object is not bound here yet (`0x241d410`, `0x36c8a10`, `0x3c3c260`,
`0x4159450`, `0x4224b30`); nothing was compiled for this pass. The counts in the sections above are from the thirteenth pass.

Fifteenth pass (2026-12-25, #3928): capture/builds.json gains the six packets behind the open rows. Five compile and all five rows are
equal: `0x241d410`, `0x3c3c260`, `0x3c3d480`, `0x4159450` and `0x4224b30`. Their builds also bind three rows as equal that differed only in
padding before. 703 of 734 rows are equal, 30 differ only in padding and one is open: `0x36c8a10`, whose harness
(RE-008-node115-register-validator) needs `ed25519-consensus` from the registry and does not build offline here.

## Reproduce

    p=research/work-items/RE-002-i11364-staking-unwind-115
    python3 $p/run.py --check            (no compiler: rows, node digests, bulk verdicts, 562 mutated-record controls)
    python3 $p/run.py --plan             (crates and probes it builds)
    python3 $p/run.py --build
    git worktree add --detach "$TMPDIR/wt" HEAD && (cd "$TMPDIR/wt" && make fde-index) && python3 $p/capture/capture.py "$TMPDIR/wt"
    python3 $p/run.py --report && python3 $p/run.py --check

--check depends on the committed inventory.tsv and the bulk results; rerun --report after either changes.
Raw output of every command: offline.log. Test: tests/test_staking_unwind_115.py.
