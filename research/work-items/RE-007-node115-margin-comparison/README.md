# RE-007 · Leverage limit comparison folds

Issue #3916, component `risk`, based on 631e3fdc8. Linux x86-64
`artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are original ELF virtual addresses. The question is what
0x38b5600 decides about two margin tables and which closures it runs.

## Observations

| Fold | FDE, end exclusive | Called at | Raw equal | Equal outside relocations |
| --- | --- | --- | ---: | ---: |
| left rows, any higher | 0x37c1b60..0x37c1d41 | 0x38b5831 | 453/481 | 449/449 |
| left rows, any lower | 0x37c0890..0x37c0a71 | 0x38b58fe | 452/481 | 449/449 |
| right rows, any higher | 0x37c0bf0..0x37c0dd1 | 0x38b5920 | 452/481 | 449/449 |
| right rows, any lower | 0x37c0de0..0x37c0fc1 | 0x38b594a | 452/481 | 449/449 |

Each fold walks one table's rows, 40 bytes apart in a deque or through the
tree iterator at 0x37c9030. It passes bounds (Unbounded, Included(key)) and
the other table to 0x3cd80d0, takes the last covered row and compares the
leverage bytes at +24. An uncovered key reaches margin_table.rs 145:105.

0x38b5600 builds both iterators, 80 bytes each with the borrowed peer table
at +72. A state word of 3 retires the first one. It returns 0 when no left
limit is higher, 1 when some are higher and none lower, and 2 otherwise.
Its two callers are 0x3f17e53 and 0x4477dae. Each passes tables that it
obtained through slot 0x64e6dc0.

## Inference and comparison limits

`src/clearinghouse/src/margin_comparison.rs` expresses this as two `all`
passes over a chain of mapped entries. Each fold is core's `Map::try_fold`
with our row, lookup and comparison closures inlined. The names of the enum and its
variants are ours. The source parent calls its folds in the same order as
the target, so the verifier assigns roles by call order, not by content.

Two source details decided the match. Moving the named range into `rev()`
keeps the deque's span swap at 0x37c1c8a that a direct `next_back` drops.
Leaving both iterator steps without an inline attribute gives the target's
register assignment in all four folds. With one on the entry step only the
left pair agrees. The five sibling margin windows still compile identically.

Of five complete functions, zero are raw-equal, four are relocation-qualified
and one is unmatched in this build. Here the parent 0x38b5600..0x38b5969
compiles to 880 bytes for 873, 876 before the row wrapper. The source passes
the folds an unused closure address in rsi and the target does not.
[RE-007-node115-margin-comparison-parent](../RE-007-node115-margin-comparison-parent/)
matches and registers the parent from a build in which it shares a codegen
unit with the folds. [records.json](records.json) keeps both parent hashes.

The helper bodies, application Location data, exception metadata and
whole-component identity remain open. Next compare 0x3cd80d0, which is
450 bytes in the target and 496 from the current source.

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) on Linux x86-64 with rustc 1.95.0,
LLVM 22.1.2. Six comparators, the Python checks and the Rust tests passed.

Proof of change: this packet registers the two right-row folds, 962 bytes.
The [parallel packet](../RE-007-alt-margin-table-compare/) registered the two
left-row folds first and keeps them. It reached the same roles and result
values from separate source, and reported the right pair as a register swap,
which the missing inline attributes resolve here. The comparator builds the probe twice with 16 codegen units, checks symbol and
FDE lengths, all eight relocations per body, linked destinations and the
four parent calls. [source.hex](source.hex) contains only compiler output
in the order above.

Runtime logs: [offline.log](offline.log) lists nine rejected controls per
fold, including each of the other three bodies. No captured program was run.

```sh
P=research/work-items/RE-007-node115-margin-comparison
objdump -d -Mintel --start-address=0x38b5600 --stop-address=0x38b5969 artifacts/node/115/hl-node
python3 "$P/verify.py"
for p in first-tier margin-search margin-resolver margin-consumers position-summary; do
  python3 "research/work-items/RE-007-node115-$p/verify.py"
done
python3 -m unittest tests.test_risk_closure_115 tests.test_clearinghouse_margin_user_state_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
