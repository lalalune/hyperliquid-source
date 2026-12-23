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
3. An exact copy (research/byte-windows/exact-copies.json label names its source) counts when its own node
   record has the same compared fields as its source and the source record is equal. No row needed this rule
   in this run: every open copy's source is open too.

## Result (767 counted rows)

| Source | Result | Rows |
| --- | --- | ---: |
| bulk ledger | equal | 454 |
| bulk ledger | padding (end-of-object DW_CFA_nop only) | 4 |
| build-variants supplement | equal | 31 |
| **this packet (new)** | **equal** | **115** |
| this packet (new) | padding | 1 |
| bulk open.tsv | not-built | 76 |
| bulk open.tsv | other-build | 2 |
| no compiled binding yet | - | 61 |
| not a compared window over one complete FDE | - | 23 |

600 of 767 rows (807,372 of 1,116,963 code bytes) have an equal unwind record; 5 more differ only by
end-of-object padding. New in this packet: 115 equal and 1 padding (0x42242b0). The new bindings come from
RE-008-i3928-stake-writers-115 (37), the trading-state-encoders harness (33), the
RE-008-node115-staking-record-writers harness (20) and 12 other harnesses and probes (results.tsv column
harness). Each new equal row stores the compiled record digest, which equals the node record digest.

Open, by cause (observation; no fix tried here):

- 28 rows of RE-009-i3928-staking-relocations-wave2-115 and 25 exact copies of
  RE-001-node115-exact-copy-registration have no compiled harness in their packets (placed bodies).
- About 40 single-file probes are modules of multi-file builds (build.sh, census.py with their own rustc
  flags: thin LTO, other codegen-unit counts, cdylib) and fail or bind nothing under the plain rustc options;
  offline.log keeps each error line. Their packets need their own build commands, the way
  RE-002-i11364-build-variants/builds.json runs them.
- The 23 rows without a complete compared window are mostly the uncompared inventory functions.

## Reproduce

    p=research/work-items/RE-002-i11364-staking-unwind-115
    python3 $p/run.py --check            (no compiler: rows, node digests, bulk verdicts, 230 mutated-record controls)
    python3 $p/run.py --plan             (crates and probes it builds)
    python3 $p/run.py --build && python3 $p/run.py --report && python3 $p/run.py --check

--check depends on the committed inventory.tsv and the bulk results; rerun --report after either changes.
Raw output of every command: offline.log. Test: tests/test_staking_unwind_115.py.
