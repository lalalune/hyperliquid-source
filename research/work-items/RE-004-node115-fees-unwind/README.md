# RE-004 #3913 / #11364 · Unwind records of compared fees windows

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only: the node is parsed,
the harness crates are compiled, never linked or run. No new code windows; this adds the unwind dimension.

## Question

The identity gate of #3913 needs unwind data compared. The bulk comparison
[RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md) (Dec 17) has a result for 264 of the
408 compared fees windows (set A of the [fees function inventory](../RE-004-node115-fees-function-inventory/README.md)).
Do the other 144 reproduce their `.eh_frame` FDE, CIE, personality and `.gcc_except_table` entry?

## Method

[unwind.py](unwind.py) takes the 144 windows, follows each registry entry's evidence and source paths to its packet,
and collects the top-level Cargo harnesses of those packets (27). It builds each one with the bulk tool's own
`compare.py` release build and ledger (`work/fees-unwind`), so binding and comparison follow the same rule: a
compiled function binds to a window when its complete code equals the node outside relocation fields, and the record
is compared by `tools/unwind_compare_115.py`. Only the fees rows are reported.

## Result

| Fees windows (set A, 420 on Dec 24) | Windows | FDE function bytes |
| --- | ---: | ---: |
| Bulk comparison, unwind record equal | 263 | 253,576 |
| This packet, unwind record equal | 149 | 179,775 |
| This packet, equal except end-of-object padding | 8 | 13,225 |

So all 420 fees windows (412 equal, 8 padding-only) now have a compared unwind record. No bound window
differs in the call-frame program, CIE, personality, LSDA or call-site ranges. (Parts one to three, Dec 17-23: 384
of 408.)
Per window: [results.tsv](results.tsv); totals: [summary.json](summary.json); all commands and output:
[offline.log](offline.log).

Seven windows that the default build of `compare.py` did not bind (`0x180e2c0`, `0x2745e10`, `0x3393070`, `0x3674670`,
`0x3ff6740`, `0x4027ad0`, `0x47e5be0`) are equal from their packets' own builds (unit counts, features, one LLVM flag
of the rolling-pair packet), fed in with `unwind.py --objects`; the commands are in the second part of offline.log.

Third part (Dec 23): 31 packets build their functions with rustc directly or from a nested harness, so
`--build` found no Cargo harness for them. [collect.sh](collect.sh) runs the own build script of each packet with
[collect_rustc/rustc](collect_rustc/rustc) first on PATH. That stand-in runs the real rustc unchanged and copies the
objects it wrote; with `SAVE_TEMPS=1` (only for the three fees-data-objects builds, which link an executable) it adds
`-C save-temps` to keep the post-LTO objects. The objects go to the ledger through `unwind.py --objects`, so the
binding rule is unchanged: complete code equal outside relocation fields. This bound 55 more windows (54 equal, 1
padding-only) and turned two padding-only results into equal ones (`0x3028a30`, `0x3f3b5c0`, now also bound from
tracker-drop). The third part of offline.log has every command and its output.

Fourth part (Dec 24): 15 fees windows registered after the third part had no row. `unwind.py --new` limits
`--build`, `--objects` and `--report` to windows without a row or with a not-bound row, and keeps the other rows.
`--build --new` built the four Cargo harnesses of their packets; [collect4.sh](collect4.sh) runs the own build
scripts of ten more packet builds (state sequence writers at three settings, row prelink, tracker readers, user
parent, referral sequence, update triplets, schedule acceptance, day parent) and feeds their objects. 14 of the 15 are equal:
`0x220f5b0` `0x224f760` `0x5279c20` `0x52c45b0` (state sequence writers), `0x273ab80`, `0x28b6ee0` `0x3c1bd60`,
`0x2f932a0` (FeeTracker visit_seq, second copy, from the tracker-readers build), `0x36a1c20` (FeeSchedule::is_valid),
`0x3c1dc70`, `0x413d530`, and the three `Exchange::fee_updates` copies `0x2beafb0` `0x54c2af0` `0x54c4510`.
The build of RE-004-node115-agy-fees-day-parent (run `a`, its save-temps objects) binds DayRates `0x5497eb0` and its
exact copy `0x28b6160` (equal) and DayParent `0x5499f70` (equal except end-of-object padding). `0x5ab80d0` and
`0x24a5b60` (now info-api) left fees set A (re-owned) and their rows
is gone; the bulk set also holds one fees window fewer than on Dec 23. The fourth part of offline.log has the
commands and output, including a first report that wrongly kept four earlier not-bound rows (fixed in unwind.py
before the final report).

Two more builds (Dec 24) bind seven windows that had no compiled body in this ledger: one release build of the
RE-002-node115-trading-state-encoders harness (codegen units 16, save-temps, the default layout of its rebuild.py,
built in a scratch target directory) binds the six volume serializers `0x27586c0` `0x2898e50` `0x3674da0`
`0x36752b0` `0x4d766d0` `0x4d77590` (ScaledAndRawVlm / AddCrossScaledVlm, registered from
RE-002-i3929-p12-trading-state-rematch), and the open-order-row crate plus `debit.rs` of
RE-009-node115-abci-signer-debit (its own cargo command) binds `0x2a8aa70`. All seven are equal.

Two rustc-direct packets bind the windows they model. lib_pic.rs of
RE-004-node115-stream-e1-fees-book-logic-wave2-byte-matches (with its stubs.rs; the helpers are black_box stand-ins,
so this is a projection, not original source) binds `0x294bcd0` FeeTracker::subaccounts_vlm_sum, and
exchange_locus_wave6.rs of RE-009-i3923-abci-exchange-locus-wave6 binds `0x28b7cf0` FeeTracker rmp SerializeStruct.
Both equal; the flags are those of the verify.py of each packet.

The placed.bin bodies of RE-001-i3913-fees-relocations-wave2 come from earlier packets that compile their source.
Their verify.py builds, run with collect_rustc/rustc first on PATH, bind `0x3c18260` (RE-004-node115-cached-fee-state)
and `0x3c1a250` `0x3c1a3f0` (RE-004-node115-indexed-fee-credit), all equal, and `0x4506370` (RE-004-node115-reward-rows),
equal except end-of-object padding.

Three exact packets landed on Dec 24 by others close extent mismatches: one save-temps release build of each harness
(RE-004-node115-fees-perp-quote-exact, -spot-quote-exact, -register-referrer-exact) binds the perpetual quote
`0x3c15ba0` (equal), the spot quote `0x3c16680` and register_referrer `0x3c193d0` (both equal except end-of-object
padding).

The reward claim writer `0x3c17fc0` is bound by the two build steps of RE-004-node115-reward-writer done by hand
(its verify.py reads cargo JSON rows that have no `filenames` and stops): a release build of
RE-004-node115-owned-fee-scaling for the tikv_jemallocator rlib, then its rustc command for `probe.rs`. Equal.

Correction: `0x46a6860` (owned fill fee scaling) was listed as a near miss because the only build fed before had a
different landing-pad tail. The verify.py build of RE-004-node115-owned-fee-scaling (its source packet), run with
collect_rustc/rustc on PATH, binds it: equal.

`0x3c1ae50` (fill-fee distribution) was the last open window. The build of
[RE-004-node115-fees-distribution-exact](../RE-004-node115-fees-distribution-exact/README.md) binds it: equal. The bulk
ledger takes its windows from the generated `research/catalogue/byte-coverage.json`, which on Dec 25 still listed the old
extent mismatch, so this one window was added to the ledger's window set by hand (last section of offline.log). The
binding rule was not changed. Once the catalogue is regenerated the plain command in collect4.sh does the same.

`0x5ab7f60` (compact segmented volume fold) has a crate, `src/node115-fees/segments`. The body registered by
RE-004-i3913-b-segments is built with `-Crelocation-model=static`; that build writes CIEs with absolute pointer
encodings (the ledger refuses personality encoding 0x3), while #115 uses encoding 0x1b (pcrel) for this FDE. The
default PIC build gives a 377-byte `node115_fee_segments::sum`, not 363. With `-Crelocation-model=pie` (and
`-C save-temps`) the same crate binds `0x5ab7f60`: code equal outside relocation fields and unwind record equal.
Inference: #115 code was generated with the PIE relocation model (as for an executable), and the static flag of that
packet only approximated it. Commands in the last sections of offline.log.

## Limits

Inference: a padding-only result means the FDE sits last in its object, as in the bulk packet. The ledger also binds windows of other components; they are not reported here.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and the locked crates in the cargo cache:

```sh
p=research/work-items/RE-004-node115-fees-unwind
python3 -B $p/unwind.py --plan
python3 -B $p/unwind.py --build     (about 12 minutes at CARGO_BUILD_JOBS=3)
python3 -B $p/unwind.py --objects NAME DIR   (packet builds, see offline.log)
bash $p/collect.sh                          (third part, about 45 minutes)
python3 -B $p/unwind.py --build --new; bash $p/collect4.sh   (fourth part, about 40 minutes)
python3 -B $p/unwind.py --report [--new]
python3 -B $p/unwind.py --check     (no compiler)
(cd $p && sha256sum -c MANIFEST.sha256)
```

New code is MIT.
