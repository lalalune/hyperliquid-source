# RE-010 #3919 Exchange cross-position fold and source deduction

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at project base 36474aec17b0221f86512b2473952ea69f6bd590.
Independent MIT Rust in src/node115-modify-window-admission/cross_summary.rs,
exported by lib.rs. Change types: non-ui.

## Proof of change

The previous source reader required an opaque summary callback. The new
source path takes an ordered position stream, balance and oracle projection
and uses row_balance::source for the downstream conversions and reserve.
The RE-007-node115-position-summary and risk-available-margin work covers
shared Risk semantics. Here the Exchange call chain fixes both selectors
and removes the need to supply position figures, tier state or summary words.

Runtime logs: offline.log includes tool versions, raw bytes, ELF VAs, FDE
bounds and relative slots. The 0x5588940 slice passes mode 4 and +0x509
to 0x447c3b0. At 0x447c421 EDX is zero, ECX is mode and R8D is the row
byte. Thus 0x3bebb13 skips nonzero position tags before indexing
oracle[asset % 10000] (stride 96, +32). At 0x3bebbaf the copied position
and price reach 0x448b800. Signed-negative price bits or signed multiply
overflow stop at 0x448b928. Entry four of the signed table at 0x7cf4cc
lands at 0x448b868. Unsigned magnitude including 2^63 is divided by
min(leverage, row byte), with either 32- or 64-bit division. Only valid
nonzero divisors and canonical position tags are claimed. Cross returns
tag zero so the fourth accumulator remains the initial balance.

The three checked sums saturate per position in signed, unsigned,
unsigned order. V/U/G denote those reports, A/B the downstream
deduction reports. The lookup bit precedes the trace in the output.
No reserve access follows a stopped fold or oversized used total.

## Reproduce from root

    p=research/work-items/RE-010-node115-modify-window-admission/transfer-cross-summary
    cargo test --locked --offline --manifest-path src/node115-modify-window-admission/Cargo.toml -q
    bash "$p/run.sh" >work/cross-repeat.log
    cmp work/cross-repeat.log "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Test results: eight tests passed. Two optimized objects and two locked
release probes compare equal. replay.py reuses the adjacent reserve packet's
ELF reader. The independent static arithmetic model uses the decoded high
multiply and signed bit tests. All 6412 rows of results matched, including
skips, bounds, mixed signs, both division widths and repeated saturation.
Replacing entry four with entry one changes the decoded destination.
Ignoring the cap changes 1001 cases. Probe uses a nonexempt zero account
and fixed reserve 100. Only the local Rust probe runs.

No target byte equivalence, masks, registration or gate requested.
No claim about panic payloads, iterator internals, ledger writes or whole
ELF. Next resolve the selected account at 0x4716be0 and eager default.
