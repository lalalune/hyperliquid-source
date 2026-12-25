# RE-002 #11364 / #3908 · Assets unwind sweep (partial)

- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed statically, never executed.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, through the build helpers of [unwind-sweep-w1](../RE-002-i11364-unwind-sweep-w1/README.md).
- **Scope**: node #115 code windows registered to component `assets` without a `dependency` tag that had no equal unwind verdict in any committed ledger (364 at registry a6231c7da0). No byte window and no acceptance gate changes.

## Question

Do the harnesses of the packets that own those windows give the same `.eh_frame` record and LSDA as #115?

## Method

`verify.py` is a copy of [unwind-sweep-storage](../RE-002-i11364-unwind-sweep-storage/README.md) with the component
filter set to `assets`. It compiles every standalone `.rs` file and Cargo harness of an owning packet, binds a compiled
function to a #115 window only when its code equals the window outside relocation fields, then compares its FDE (call
frame program, CIE, personality) and LSDA with `tools/unwind_compare_115.py` rules. Exact-copy windows take the packet of
the window they copy (label `copy of node115-... (0x...)`).

## Result

(`summary.json`, `results.tsv`; every number below is in `offline.log`)

| Group and verdict | Windows | FDE bytes | LSDA bytes |
| --- | ---: | ---: | ---: |
| open.equal (record equal) | 263 | 18,756 | 9,585 |
| open.padding (equal apart from end-of-object DW_CFA_nop) | 44 | 3,268 | 1,318 |
| total rows | 307 | 22,024 | 10,903 |

Rerun of 2026-12-24 (last section of offline.log): Cargo harnesses of packets that landed or changed since the
previous run were built (478 harnesses attempted, 178 with functions). Rows went from 184 to 194, and equal from 164 to 175.
The three earlier differences in RE-004-i3908-b15-token-credit-events and two new ones in
RE-004-node115-asset-name-parse (0x2c6fa00, 0x2c6fdb0) were LSDA call-site tables: harness boundary stubs that only
call black_box are inferred nounwind, so rustc drops call-site entries that node 115 has. After a panic path was added to those
stubs in the two packets, all five are equal. 0x5181da0 left the table because another committed ledger now holds its verdict.
The previous table: equal 164, padding 17, call-site-ranges 2, cfa-and-table 1, total 184.

--ingest-objects NAME DIR... (added 2026-12-24) adds the objects that a packet's own replay script built to the
ledger, for packets whose flags the generic passes do not reproduce. The first use took the three probes of
RE-001-node115-l1-quantity-json (build.py size, signed and ntl): 12 more rows, 8 equal and 4 padding. That made
194 rows with 175 equal into 206 rows with 183 equal (last section of offline.log). The second use took the replay builds of
RE-001-node115-token-info-writers-dual (check.py), RE-004-pair-checks-115 (replay.sh), the four configurations of
RE-010-i3919-exchange-state-readers (build.sh) and the save-temps build of RE-004-node115-spot-claim-and-moves: 20 more
equal rows (writers-dual 6, exchange-state-readers 6, spot-claim-and-moves 4, pair-checks 3, json-struct-readers-wave2b 1),
so 226 rows with 203 equal. Files that are not x86-64 relocatable objects are skipped.

ingest_replays.py (2026-12-24) runs the replay.sh of every packet in open-2026-12-24.txt (the --open list) and
ingests the objects each one leaves under work/ or TMPDIR. 47 packets have a replay.sh; their objects added 56 rows,
38 equal and 18 padding, spread over 44 packets with one to three windows each. That gives 282 rows with
241 equal and 41 padding, still with no row that differs apart from padding. The same run with check.sh over open-2026-12-24b.txt
(5 packets) added 4 equal rows (spot-twap-placement 2, spot-slot-collection 1, spot-iterator-compiled 1): 286 rows, 245 equal. With build.sh and --out-arg (each script gets a new path work/uaN) over
open-2026-12-24c.txt, 14 packets ran and 16 rows were added, 13 equal and 3 padding (the three elf-price-readers rows):
302 rows, 258 equal, 44 padding. Scripts that need more than one argument (state-sequence-writers) or other inputs
exited without objects. The 14 build.sh configurations listed in the RE-002-node115-state-sequence-writers README, ingested one by one,
made its 5 open assets windows equal: 307 rows, 263 equal, 44 padding. Its two agents configurations exit 101 and leave no objects.

The first --report run in offline.log listed 3 of the 136 equal rows as improved over a worse verdict in another
ledger. Once this packet results.tsv exists, tools/unwind_registry.py merges the best verdict per window, so the
second --report sees no prior for them and writes them as open.equal. The rows are the same.

186 standalone files (47 compiled) and 78 Cargo crates were built. A second pass (`--rustc-thinlto-open`, added 2026-12-23) rebuilt the 152 standalone
files of the packets that were still open with the ThinLTO options many assets replays use (`-Clto=thin
-Ccodegen-units=16 -Csave-temps`, objects `probe.*.rcgu.o`); 33 compiled and 28 more assets windows got an equal
record (market-quantity-debug 13, assets-token-info-serializers-wave1 6, trailing-retracement-debug 4,
perp-quantity-fmt 3, core-debug-partials 2). Its harness rows carry the suffix `[thinlto cgu16]`. The non-equal compiled records are kept in
`records.jsonl`, so `verify.py` rechecks all rows without a compiler. `tools/unwind_registry.py` imports
`RE-002-i11364-unwind-sweep-*/results.tsv`, so these verdicts count in the #11364 summary.

## Observations, inferences, unknowns

- Observation: no row differs apart from padding after the 2026-12-24 rerun.
- Inference: padding rows say only where the function sits in its object file; the call frame programs are equal.
- Unknown: about 190 assets windows stay without a verdict (count over every committed ledger, 2026-12-23). Their packets build with bespoke replay scripts (thin LTO,
  codegen units, path remaps) that the generic sweep flags do not reproduce, or their harness did not bind. This is not
  an identity claim for the module.

## Reproduce

    P=research/work-items/RE-002-i11364-unwind-sweep-assets
    python3 -B $P/verify.py
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --rustc-open --cargo-open --jobs 2
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --rustc-thinlto-open
    python3 research/work-items/RE-001-node115-l1-quantity-json/build.py size work/q115al-size
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --ingest-objects research/work-items/RE-001-node115-l1-quantity-json/build.py:size work/q115al-size
    python3 research/work-items/RE-001-node115-l1-quantity-json/build.py signed work/q115al-signed
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --ingest-objects research/work-items/RE-001-node115-l1-quantity-json/build.py:signed work/q115al-signed
    python3 research/work-items/RE-001-node115-l1-quantity-json/build.py ntl work/q115al-ntl
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --ingest-objects research/work-items/RE-001-node115-l1-quantity-json/build.py:ntl work/q115al-ntl
    (the other --ingest-objects builds and paths are listed command by command in offline.log)
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/ingest_replays.py replay.sh $P/open-2026-12-24.txt
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/ingest_replays.py check.sh $P/open-2026-12-24b.txt
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/ingest_replays.py build.sh $P/open-2026-12-24c.txt --out-arg
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --report
    python3 tools/run_tests.py --only tests/test_unwind_sweep_assets_3908_115.py

`verify.py` without options rechecks the 307 rows and 6 negative controls (all rejected) against #115.
