# RE-007 #3916 · Risk · Debit of a converted share

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. Independent MIT Rust.
The RE-007 risk inventory attributes this FDE via types.rs:159:50.
RE-008-i3919-begin-block-dust-proceeds established normal behavior in
44 runs (vectors SHA-256 79da6cbe034e3f89fa89ce2c2f8880073dd317ef27b77a8bf1132dd0b279d6fb).
Its subtraction mutation tests the ordinary path. The new question is
which writes survive each unsigned borrow at the conversion consumer.

## Observation

ELF VAs. GNU readelf -wf reports FDE .eh_frame+0x59b8a0 covering
[0x3bfaec0,0x3bfb644). Replay checks its PC-relative range and decodes
from entry. File offsets subtract 0x1000 for text and 0x2000 for
.data.rel.ro. The prior packet identifies the caller at 0x54adba8.
After the split call at 0x3bfaff9, tag 0x1a2 takes the success path.
For a nonempty result, 0x3bfb12a loads RBX from row +24. A zero AL
at 0x3bfb16a exits the loop. The call at 0x3bfb258 supplies RAX.

The two decoded blocks in offline.log give the following partition
for entry words T, H at RAX and RAX+8 and unsigned RBX quantity Q.

* T < Q branches at 0x3bfb266 before either store. RDI identifies
  types.rs:159:50. Slot 0x64df830 resolves to 0x1680c10, followed by UD2.
* T >= Q stores T − Q first. H < Q falls through 0x3bfb276 with
  H still intact. EDI is zero, RSI identifies impl_wei.rs:6:1 and
  slot 0x64e4ea8 resolves to 0x4524e40. On return EAX is cleared,
  zero-extending through RAX. The store at 0x3bfb289 thus writes zero.
* H >= Q after the first store skips that call and stores H − Q,
  including equality. Both hold paths continue at 0x3bfb28d.

## Inference and limits

T and H are total and hold, Q a converted share in raw integer units.
The two calls appear to be fatal and reporting paths respectively.
Exit::TotalFailure marks the edge before the fatal call. The callback
exposes write ordering assuming a returning report preserves the pair.
No helper internals, unwinding, aliasing, scale, or reachability of
inconsistent pairs after a grant are established. Next check whether
the grant and subsequent lookup always select the same pair.

## Evidence

Change types: non-ui

Test results: From repository root on Darwin arm64 with Python 3.12.14,
Capstone 5.0.7, rustup with installed 1.95.0 and Linux x86-64 std, run

```sh
P=research/work-items/RE-007-i3916-115-3bfaec0
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$P/replay.py"
```

Proof of change: debit.rs compares the local branch contract with
checked arithmetic over 343 triples, including sign-bit and maximum
boundaries. The baseline projects the two plain subtractions in
src/exchange/src/spot_dust_proceeds.rs with overflow checks disabled.
203 final pairs differ from wrapping, all outside the sufficient-balance
domain. No claim of a reachable defect. Three decoded substitutions
and one Rust write-order mutation must fail.

Runtime logs: offline.log retains disassembly, baseline and new results.
Only the independent tests execute. Linux objects are compared to each
other without masks. No target body match, helper or relocation closure,
registry entry, whole-ELF credit or gate change.
