# RE-010 #3919 exchange residual selection across mixed accounts

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 859f920e311199e615d40668edfdafb9dc1d05a4. MIT Rust and offline fixtures.

## Reproduce

From root with cached dependencies, rustc 1.95.0, Python and binutils

    p=research/work-items/RE-010-node115-exchange-funding/mixed-ledger
    bash "$p/check.sh" > work/mixed.log
    cmp "$p/offline.log" work/mixed.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: At base, Ledger could only run one storage kind per
batch. MixedFundingLedger now dispatches each account within the same
address-ordered reduction and looks up the winner in its original store.
In [probe.py](probe.py) the three fixture substitutions change only
physical placement and readback in the parent settlement interpreter.
ELF VA 0x391419a calls 0x4205370 whose iterator 0x45050e0 consumes
wrapped five-entry deques or one-level trees with 32, 33 or 65 entries.
Five rates select four nonzero sizes. Unrated rows have nonzero sizes.
After sorting, 0x44776fd calls 0x4203d00. The lookup at 0x4203d2e
uses 0x3cd25ef and 0x3cd270d to retain the trees, follows child
+0x328 at 0x3cd28d9 and returns the value checked at 0x4203e80.
Only first-leaf hits are exercised. See position-tree-iteration for
iterator layout. No inference of actual allocation history.

Test results: 60/60 rows agree per profile, 648 records, 13 restricted
batches. Of 57 winners, 10 compact and 16/17/14 tree by increasing
length. 29 isolated corrections. All three altered debit instructions
changed output. 13 focused tests per profile. Replayed compact-ledger
with only the source digest line changed from
6990ddf7dd2a24a78c3659e233c8ec26b1d2a1ee52834b84c302bf402ad0ed06.

Runtime logs: [offline.log](offline.log) contains FDE hashes, toolchain,
raw snippets, input and target rows in compact-ledger format and Rust
result hashes. No masks, byte identity, placement or gate requested.
Parent allocation, logging and scheduler contracts apply. Clearinghouse
still uses the tree projection. Next follow the less-than-32 conversion
during residual lookup, which this comparison excludes.
