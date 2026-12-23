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

The function inventory (RE-008-i3928-staking-function-inventory-115, 767 counted rows) fixes the staking
denominator. Identity needs the unwind data of those functions too. How many of the 767 have an .eh_frame
record (FDE, CIE, personality) and exception table equal to a compiled function, and what is open?

## Method

1. Join the 767 counted rows (sets A, B, C, M, P, T) with the bulk ledger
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
   is built instead.
3. The packets whose code comes from multi-file builds (build.sh, census.py, verify.py --rebuild with their
   own rustc flags: thin LTO, other codegen-unit counts, cdylib, --extern crates) are built by their own
   commands, listed in capture/builds.json. capture/capture.py runs them at the root of a scratch git worktree
   of this checkout (so packet scripts write nowhere here) with capture/sitecustomize.py on PYTHONPATH: after
   every rustc or cargo subprocess it copies the new x86-64 relocatable objects of its working, -o, --out-dir
   and CARGO_TARGET_DIR folders, and the members of new rlib archives; objects below the worktree work/ folder are added too. All objects go to the
   same ledger under the same binding rule. A command that fails after compiling still contributes its
   objects; its exit code and last error line are kept (offline.log). A command that fails before compiling
   (for example a packet's own input-drift check) contributes nothing.
4. An exact copy (research/byte-windows/exact-copies.json label names its source) counts when its own node
   record has the same compared fields as its source and the source record is equal. No row needed this rule
   in this run: every open copy's source is open too.

## Result (767 counted rows)

| Source | Result | Rows |
| --- | --- | ---: |
| bulk ledger | equal | 454 |
| bulk ledger | padding (end-of-object DW_CFA_nop only) | 4 |
| build-variants supplement | equal | 31 |
| **this packet (new)** | **equal** | **191** |
| this packet (new) | padding | 16 |
| bulk open.tsv, no new binding | not-built | 42 |
| no compiled binding | - | 7 |
| not a compared window over one complete FDE | - | 22 |

676 of 767 rows (908,057 of 1,116,963 code bytes) have an equal unwind record; 20 more differ only by
end-of-object padding; no row differs otherwise. New in this packet: 191 equal and 16 padding. One row needed a build variant: 0x3c35fe0 (expire,
RE-008-node115-staking-identity-batch-21) has equal code but its first call-site range starts at +434 in #115
and at +466 in the probe build, because the probe stub for its callee 0x3689390 (Tracker::take, called at +453)
only calls black_box and LLVM marks it nounwind. capture/variant_b21.py gives the stub a panic path that never
runs; the code still compares 2893/2893 and the record is then equal (inference: 0x3689390 may unwind in #115). 115 of the new equal rows come from crate and probe builds (largest:
RE-008-i3928-stake-writers-115 36, RE-002-node115-trading-state-encoders harness 33,
RE-008-node115-staking-record-writers harness 20) and 76 from the captured packet builds. Each new equal row
stores the compiled record digest, which equals the node record digest (results.tsv columns node_record,
compiled_record, harness, symbol).

Open (observation; 49 rows besides the 22 below):

- 24 rows of RE-009-i3928-staking-relocations-wave2-115 and 6 exact copies of
  RE-001-node115-exact-copy-registration: placed bodies, no compiled harness in their packets.
- 7 rows of packets whose own check stops before compiling on input drift (staking-proposal 1, staking-rmp-low 2,
  staking-rows-rmp 1, staking-user-times 1, staking-validator-rmp 2) plus 0x4225b80, registered by no packet; their crates were
  built in step 2 and bind none of these rows.
- 3 rows of RE-002-i3929-p12-trading-state-rematch (found there at codegen units 4, 12 or 32, not built here),
  5 of RE-008-alt-serializer-abi/-reserve and 1 of RE-002-node115-vendored-p16-json-readers (replay.py
  compiles nothing or refuses: 'every function is built'), 1 each of RE-008-staking-byte-sequences and
  RE-008-staking-json-state.
- 22 rows have no compared window over one complete FDE: 18 uncompared inventory functions and 4 registered
  windows that do not span their FDE.

## Reproduce

    p=research/work-items/RE-002-i11364-staking-unwind-115
    python3 $p/run.py --check            (no compiler: rows, node digests, bulk verdicts, 382 mutated-record controls)
    python3 $p/run.py --plan             (crates and probes it builds)
    python3 $p/run.py --build
    git worktree add --detach "$TMPDIR/wt" HEAD && (cd "$TMPDIR/wt" && make fde-index) && python3 $p/capture/capture.py "$TMPDIR/wt"
    python3 $p/run.py --report && python3 $p/run.py --check

--check depends on the committed inventory.tsv and the bulk results; rerun --report after either changes.
Raw output of every command: offline.log. Test: tests/test_staking_unwind_115.py.
