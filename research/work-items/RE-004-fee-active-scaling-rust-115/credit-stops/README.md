# RE-004 #3913 — secondary credit stop points

Fees, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a92d8e05aa47aa56416115a4e64b33c2306c5297. MIT.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 LLVM 22.1.2.
Static offline only. Only independent Rust executes.

```sh
set -eo pipefail
d=research/work-items/RE-004-fee-active-scaling-rust-115
q=$d/credit-stops
mkdir -p work
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit; do
python3 -B $d/$x.py | diff -u $d/${x%/*}/offline.log -
done
rustfmt --edition 2021 --check src/node115-fee-active-scaling/lib.rs $q/driver.rs
sha256sum -c $d/MANIFEST.sha256
sha256sum -c $q/MANIFEST.sha256
```

## Evidence and comparison

Change types: non-ui

Proof of change: Structured credit.rs already saturates both final words.
New credit_secondary in src/node115-fee-active-scaling/lib.rs exposes
the two lookup and two diagnostic boundaries to a fallible ledger adapter,
including the retained first store on a second lookup stop.

Runtime logs: [offline.log](offline.log) contains complete VA FDE
[0x3c1a250,0x3c1a3eb), both distributor call sites, nine direct
callee extents, both diagnostic RELA edges, trace hashes and examples.
Zero RCX branches straight to RET. After the first lookup the interpreter
follows decoded operands from 0x3c1a334 to the epilogue. Carry invokes
0x4524e40 before the corresponding store. The saved original value is
added again on return and CMOVAE leaves all ones on carry. The first
store at 0x3c1a340 precedes state+0x138 and the original user pointer
entering 0x3cd5840. The result of 0x3f171d0 and saved key feed
0x3cd0da0. 0x3f14f20 returns the second word stored at 0x3c1a38c.

Test results: 3,430/3,430 opt0 and opt3 matches, no dependencies,
edition 2021 rlib. Seven boundary values per word and amount, two keys,
five stop policies. Moving saturation before the hook corrupts 966 traces.
Prior three replay logs unchanged before updating the live source hash.

## Limits

The first lookup is abstracted through its return. Second lookup stop
is sampled at inner entry before resolving the word. Map internals,
insertion effects and actual diagnostic termination are outside scope.
Stops are observations of prefixes, not recovered ABI errors. No byte
comparison, masks, registration or gate requested. Next join the raw row
numerator conversion and remainder path to these ordered writes.
