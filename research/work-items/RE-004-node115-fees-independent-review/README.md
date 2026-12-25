# RE-004 #3913: Independent review of the fees component

- Component: fees. Issue: #3913 (left open; nothing here requests a gate).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked). ELF virtual addresses, exclusive ends.
- Reviewed: main `b2feeec38f` (2026-12-25 09:12 UTC). #19702 merged at 06:49 UTC as `7a25dd9e0c`; its two packets
  are byte for byte what I had checked at `8220fa8e84`. The reviewer took no part in the work.
- The rebuilds, vectors and changed-code runs used main `155b768b19` to `2961c87df7`. `src/node115-fees` and the quote code are the same in `b2feeec38f`; the
  windows, lists and unchanged tests were run again there.
- Static analysis only. The node was parsed and read by interpreters, never run.

## Verdict: not yet

| Part of "Closing this issue" | Clause | Result |
| --- | --- | --- |
| mapped | tier and rebate selection, windows, roles, scaling, rounding, eligibility located | **MET** |
| mapped | ledger settlement and time source located and bound to callers | **NOT MET**: located in prose, but the writers and daily drivers have no owner |
| mapped | a reviewed list of functions | **NOT MET**: the list is the registry itself; one function is missing, others have no owner |
| built | the service builds | **MET** for `src/node115-fees` and `src/hl-node` |
| built | with its real dependencies and units | **NOT MET** |
| behavior | tier and window boundaries, roles and rebates, rollover, zero and extreme values, overflow | **MET** in single packets, see the gaps below |
| behavior | restart, exact ledger results, failure order | **MET** for the covered paths |
| behavior | invalid tables | **MET** for NaN, infinite and unsorted stake rows; an unsorted volume table has no vector (the schedule check `0x36a1c20` refuses one) |
| behavior | floating-point environment | **NOT SHOWN** |
| identity | tier and window code | **MET**: all 430 registered windows equal the node outside relocation fields |
| identity | settlement code | **NOT MET**: 21,840 bytes in 6 functions were never compared |
| identity | tables, constants, diagnostics, relocations | **NOT MET** in full |
| identity | unwind data | **NOT MET**: 3 windows (3,369 bytes) have no compared record |
| identity | `total_function_windows` from a reviewed inventory | **NOT MET**: 429 in `progress.json`, 430 registered, one function missing |

## 1. The function list

`denom.py` and `denom2.py` build a list without the inventory: every function that uses a panic location of
`l1/src/fees/compute.rs`, `l1/src/fees/fees.rs`, `l1/src/raw_vlm.rs` or `l1/src/scaled_vlm.rs`, or a type name of fees
([own-seeds.tsv](own-seeds.tsv)), then callers and callees in a call graph of all 135,313 functions decoded here.

- **The inventory cannot find its own gaps.** Its set A is "registered under fees" and the other sets are empty. The count moved 447, 449, 428,
  416, 421, 418, 420, 429 with registrations, and the registry went from 428 to 430 during this review. Now 430 windows (459,570 bytes) are registered. `0x5b49e20` (755 bytes) is not in
  the inventory yet.
- **Missing** ([missing.tsv](missing.tsv)). Three functions without an owner are called by fees functions only:
  - `0x3c1ba40` (789 bytes) lies inside the fees unit `0x3c154d0..0x3c1fd80`, where it is the only function without an owner.
    Its caller `0x465f420` is a fees window with a dependency tag, and rule C of the inventory does not follow those.
  - `0x58dd1e0` and `0x58ddbc0` (2,522 bytes each) belong to the spot code: their locations are in `spot_meta` and books.
  - A fourth, `0x3876290` (2,274 bytes), had no owner when the review began. `c5e5b7e368` matched it on 2026-12-25. The inventory had not listed it.
- **Settlement has no owner.** The issue and the mapped inventory cite `0x44896f0` and `0x3c10000` as the settlement and
  `0x54c7b10` as the daily selection. They, `0x44859a0`, `0x3c0e500` and `0x54c6f10` are registered nowhere.
- **Probably not fees:** `0x54c6a10` and `0x54c6c90` ("daily fee sweep", 637 bytes each). They call order placement
  and the two spot functions above. The owner inventory doubts them too.
- **Same kind of function, counted differently.** 35 readers that name a fees type count as first-party (119,560 bytes),
  25 others carry a dependency tag (154,959 bytes). Example: the `FeeSchedule` reader `0x337dc30` counts, `0x18ff260` does not.
- **The 68 unowned callees:** the later packet has 50 left. Of these, 42 are registered now and 8 are not (22,110 bytes):
  `0x4472010` `0x4e386d0` `0x54df920` `0x54e03e0` `0x58dd1e0` `0x58ddbc0` `0x593be40` `0x593cad0`.

## 2. Identity

`ident.py` recomputes every window from the registry with its own ELF, unwind and relocation reader ([windows.tsv](windows.tsv)).

- 430 of 430: digests right, extent is one function, 77 raw-equal, 353 equal outside fields, 0 different. All 8,200 recorded
  fields are real operand fields and mask 32,800 bytes, of which 30,294 differ. Nothing else is masked. No recorded destination contradicts the node.
- **Raw-equal means little here.** The 77 windows are 3,069 bytes. In 71 of them the packet wrote the node's address into the operand.
  Counterexample: 9 of the 25-byte "expecting" windows (`0x36ccf70`, "tuple struct Discount") come from a harness whose text is
  `"xxxxxxxxxxxxxxxxxxxxx"` (`main.rs` line 108 on). The text was never compiled. Equal without any help: 6 windows, 794 bytes.
- **Most fields say nothing about their target.** In the lists the registry cites, 4,160 fields have only an offset and 1,055 only a
  label. 45 windows (23,071 bytes) are copies of another window whose callees or data may differ, as their labels say.
- **Rebuilds** ([rebuild.tsv](rebuild.tsv)): 30 windows drawn with seed `3913202612` and the 7 core functions of the checklist (one is in
  both), then `0x3876290`: 37 in all. Every body came out of a fresh rustc 1.95.0 build. The unwind record is equal in all 28 that I could compare; 9 exist only as object files.
- **What the rebuilds do not reproduce.** For the core functions all constants and jump tables are equal, but most source
  locations differ, and about half of the call fields of the quotes and the distribution reach a callee of another size (7 of 13, 8 of 15, 14 of 18). The matched
  sources are separate harness crates; `src/node115-fees` compiles to other code.
- **Not reproducible offline from the repository:** RE-001-node115-first-party-serde-wave3-census needs `serde_path_to_error`
  0.1.20, which is not vendored (I used 0.1.17 in a copy). `build.sh` of RE-002-node115-serde-family-b sets the linker of the host to `true` and stops
  at the first build script; RE-002-node115-elf-json-struct-readers works only with its own `build.sh`. RE-004-node115-fees-solvency-leaf locks
  crates that no vendor directory has together (`cc` 1.15.0, `libc` 0.2.192). I built it in a copy with vendored crates and no lock file (`rebuild4.sh`).
- **Unwind:** three windows have no compared record, neither in the unwind packet nor in their own: `0x3ebfdb0` (1,185 bytes), `0x413c740` (1,429) and
  `0x5b49e20` (755). `0x413c740` was in the inventory of the day when the packet said 420 of 420. Six more (`0x28b6790` `0x28b87e0` `0x2c2cb40` `0x3876290` `0x3c1c2d0`
  `0x3c1d830`) have no row there, but their own packets record the unwind program and exception table. I compared those with the node (`unwown.py`): equal. Eight rows are equal except padding.
- **Data:** the location object `0x6493610` (`l1/src/fees/compute.rs:45:42`) is still not equal to any build.

`0x3c1ae50` is matched twice: by RE-004-node115-fees-distribution, which the registry uses, and by RE-004-node115-fees-distribution-exact of #19702. I rebuilt
both. The identity counts above need only the first. Only the unwind row of `0x3c1ae50` depends on #19702.

## 3. Behavior

`vectors.sh` recomputed the target vectors of 13 packets with their interpreters: all equal, no file changed. The Rust tests pass:
`node115-fees` 190, `action-dispatch --lib` 33, `hl-node --lib --test trades` 466.
`mutate.py` then changed one place of the Rust code at a time ([mutations.tsv](mutations.tsv)): 37 changes, 32 noticed. Of the other five, two cannot be seen from
outside: the order inside `owned_scaling.rs` (each failure is the same panic) and the zero-rate case of the quote (a quotient that is not finite gives 0 too). Three are gaps, kept as counterexamples:

- **Share limit 1.01 changed to 1.0** (`credit.rs`): no test of the crate fails. A share of 100,500 with a total of 100 pays 100 to its row; with the change the last address gets it.
- **Unsorted volume table** (`selection.rs`): cutoffs of 20 and 10 (after the division) and a volume of 15 give the second row; a scan from the front gives none.
- **Exchange volume of 15 days instead of 14** (`src/hl-node/src/fee_tiers.rs`): volume 15 days ago raises the maker threshold and no node test sees it.

The tests of `src/hl-node` ran only for its own file and 7 other changes; the rest ran in the crate that was changed. The referral volume cap is noticed by the quote vectors, but by no test of `src/hl-node`.

No vector covers:

- **Floating-point environment.** The interpreters assume rounding to nearest and masked exceptions. My own scan finds no
  instruction in `.text` that loads the control word (`ldmxcsr`, `vldmxcsr`), so the default holds in node code. No packet says so.
- **Fill writer `0x44896f0`:** volume trees of height 2 and more, root splits, lane overflow, scale tables with more than 16 buckets.
- **Spot writer:** 835 of 1,001 instructions run; new map entries are not among them.
- **Trials:** the loop over linked users and the date overflow of the trial gate.
- **Overflow reports of the quote:** the Rust quote does not send them.
- **One check of the whole:** no test runs selection, quote, settlement and the next day against target results.

## 4. The service

`src/hl-node` does use the tier selection: `select_fees` runs on a new day and the fill reads the result. The test
`fees_follow_the_volume_of_earlier_days_and_the_stake` crosses a tier boundary and restarts the node after each block. It passes. Limits:

- Only tests set a schedule. `Trading::new` has none, and no other code of the node gives it one except a stored ledger.
- Volume comes from the perpetual fills of one exchange. Spot volume and other exchanges are not counted, and a fee trial is an error.
- **The code with the best vectors is not the code that runs.** Nothing outside `src/node115-fees` calls `rate_selection_triplets.rs`, `fill_settlement.rs`,
  `daily_trial.rs` or `volume_fold.rs`. The node uses `selection.rs`: making its maker tier read both lanes fails two written tests, but not the target vectors of `0x54c2af0`.
- `src/node115-fees` depends on path crates of this repository only. The node's fees code uses indexmap, chrono, serde and rayon.

## 5. Checklist of the issue

| Item | State | Evidence |
| --- | --- | --- |
| `0x3c1ae50` | done | `36f5fa09e4`; also #19702; rebuilt here |
| `0x3c15ba0`, `0x3c16680`, `0x3c193d0` | done | `3bf839c5e5`, `8e73def01b`, `e13bfa85a7`; rebuilt here |
| `0x2beafb0`, `0x54c2af0`, `0x54c4510` | done | `28ac0c6cc2`; rebuilt here |
| `Flags` writer `0x549fe10` | done | registered under orderbook |
| Day-rate writers `0x5499f70`, `0x549ac10`, `0x548df30` | done | `0x548df30` belongs to exchange |
| Decoders `0x2f932a0`, `0x180e2c0`, `0x47e5be0`, `0x2f8e920` | done | `0x47e5be0` rebuilt here |
| `0x5612500`, `0x3c1dc70`, `0x548dce0`, `0x54990e0`, `0x52f88e0`, `0x55fd910` | done | `0x5612500` and `0x55fd910` are copies with differing referents |
| Paths of `0x3c15ba0` that no vector reached | done | RE-004-i3913-quote-residual-paths: 579 of 593 run, 14 shown unreachable |
| Vectors for `0x3c193d0` | done | RE-004-i3913-register-referrer-emulation |
| Branches of `0x44896f0` | partly | growth path and date rows done; tall trees open |
| `selection.rs` connected to `trades.rs` | done | section 4, with its limits |
| Evidence list and counters | not done | 429 in `progress.json`, 430 registered |
| 68 unowned callees | not done | 8 have no owner, others are leads |

## What must happen before the issue can close

1. Give the 9 functions of [missing.tsv](missing.tsv) (25,752 bytes) an owner, and compare those that are fees code.
2. Build the inventory from the binary, not from the registry, decide the tag of the 25 readers, and set the count from it.
3. Compare the unwind data of `0x3ebfdb0`, `0x413c740` and `0x5b49e20`, and the object `0x6493610`.
4. Record a destination for the 5,215 fields that have none.
5. Add vectors for the gaps of section 3, and one test of the whole path against target results.

## Not checked

- The inferred names of types and fields, and whether each of the 353 bodies is the right source and not only equal code.
- `owners.tsv.gz` (Git LFS) was not available, so the inventory's own generator was not replayed.
- The interpreters themselves: I reran them, but did not write a second one.
- The unwind records outside the rebuilt windows and the six above.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12.3, capstone 5.0.7, llvm-objdump 18.1.3. No download.

```sh
mkdir -p work/r && cp research/work-items/RE-004-node115-fees-independent-review/scripts/* work/r/
python3 work/r/graph.py && python3 work/r/a.py && python3 work/r/denom.py && python3 work/r/denom2.py
python3 work/r/ident.py && python3 work/r/tgt.py && python3 work/r/sample.py
bash work/r/rebuild.sh; bash work/r/rebuild2.sh; bash work/r/rebuild3.sh; bash work/r/rebuild4.sh; python3 work/r/rbcheck.py; python3 work/r/expect.py
bash work/r/vectors.sh; python3 work/r/mutate.py; bash work/r/final_tests.sh; python3 work/r/now.py; python3 work/r/unwown.py; python3 work/r/export.py
(cd research/work-items/RE-004-node115-fees-independent-review && sha256sum -c MANIFEST.sha256)
```

`rebuild.sh` reads the second match of `0x3c1ae50` from an extract of #19702 at `work/pr`; on main it is in `research/work-items`. `rbcheck1.json` and `rbcheck2.json` are saved copies of `rbcheck.json`,
because the build trees were deleted between the runs. New code is MIT.
