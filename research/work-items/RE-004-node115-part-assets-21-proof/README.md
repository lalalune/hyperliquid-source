# RE-004 #3908 assets, part-assets-21, Linux x86-64 node #115

Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e32cc41f1576485e55ccdba707da6d3eed46713e. Independent MIT Rust in
src/node115-quantity-source/lib.rs. Does the quantity computation continue
through overflow reports, and what happens to later positions?

## Observations

offline.log records original ELF VAs, bytes without masks, versions, actual
.eh_frame entries and selected RIP-relative calls resolved through RELATIVE
relocations. Capstone x86-64 linear decoding checks all direct jump targets
against instruction starts within each extent. This checks local edges only.
Both 0x446be39 (flag zero, mode four) and 0x447c421 (caller parameters)
use slot 0x64e6d20 for 0x3beb980. The latter sweep has separate reserve
semantics already modeled in node115-risk-ntl-value-readers. The catalogue
contains 0x446bdd0 and 0x3beb980, no entry starting at 0x447c3b0 on inspection.
No new registerable compiler match or gate change.

At 0x3bebbf5 JO selects the sign-dependent clamp (SAR/XOR then CMOVO).
After the call at 0x3bebc68 execution checks the requirement addition
on this path at 0x3bebc71. Carry branches at 0x3bebc01 and 0x3bebc09
select unsigned clamps to all ones via CMOVB. The first rejoins magnitude
addition at 0x3bebc96. Each call resolves to 0x4524e40. The row loop
returns via 0x3bebc2a. At 0x446be47 JS rejects the high bit of requirement
before subtraction. JO at 0x446be58 selects another clamp and report, then
the address predicate and floor/reserve subtraction still run.

## Interpretation and scope

Assuming normal reporter returns, the signed difference can overflow only
downward. Each row resumes from its saturated accumulators. Later opposite
products can move the net off its limit. A later positive unsigned add can
report again. The new quantity_with_diagnostics observer receives row and
stage, including events before terminal failures. Existing quantity and
mode_four retain their first-stop semantics. The crate uses std BTreeMap
and the path module node115-margin-range/position-modes/src/lib.rs
(dispatch, magnitude, quotient), with no external Cargo dependencies.
Valid tables, successful initialization and native visitation order remain
premises. Reporter effects, unwind, physical storage, other modes and the
sweep caller remain outside this comparison. A next check would trace the
reporter's return conditions. No capture execution or machine-code identity
claim.

## Evidence

Change types: non-ui

Test results: debug and release each pass 10 unit tests and the original
vector test. The new unit test checks MAX + 5 clamped before -5 and two
unit costs. The original RE-010-node115-vault-capacity-e2e parser and
capacity_vectors.tsv are hash pinned and unchanged. The packet compiles
continuation.rs alongside that parser in ignored work/, redirecting only
its include path. It separates the report column before parsing the terminal
outcome. Expectations are retained #115 byte-interpreter results with a
returning reporter hook, not fresh native runs.

Proof of change: previously 147 cases ended at their first report in this
crate. Now 71 reach their expected value and 76 reach a later stop (55
signed-range, 9 product, 8 bounds, 4 divisor). Across 570 valid cases all
1,070 reports match in order (370 net, 166 requirement, 513 magnitude,
21 difference). 70 invalid table cases remain excluded. Changing only k10's
third report from M8 to M9 in a scratch vector fails the ordered comparison.
An initial edit of the earlier parser failed make verify on its pinned hash.
That edit was reverted and the independent harness preserves the original.

Runtime logs: offline.log. Reproduce from repository root with Python 3.12,
pyelftools 0.32, Capstone 5.0.7 and Rust 1.95.0.

```sh
make doctor
make verify
export CARGO_TARGET_DIR=$PWD/work/a21target
p=src/node115-quantity-source/Cargo.toml
cargo +1.95.0 test --offline --locked -j2 --manifest-path $p
cargo +1.95.0 test --offline --locked -j2 --manifest-path $p --release
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path $p --all-targets -- -D warnings
d=research/work-items/RE-004-node115-part-assets-21-proof
python3 $d/verify.py >work/a21replay
diff -u $d/offline.log work/a21replay
(cd $d && sha256sum -c MANIFEST.sha256)
```
