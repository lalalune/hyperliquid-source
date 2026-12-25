# RE-004 #3908 — Tag 200 formatting stops before spot conversion

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `04ec59cf32426a2d8f701517db48d377172c1b71`.

## Reproduce

From the project root with work/ present, run

```sh
d=research/work-items/RE-004-node115-spot-quantity-event-replay/tag200-journal
bash "$d/run.sh" > work/tag200.log
cmp "$d/offline.log" work/tag200.log
cargo test --offline --locked --manifest-path src/node115-spot-scalar-conversions/Cargo.toml
```

The retained log includes tool versions, input and fixture SHA-256,
comparison counts, negative control and unmasked GNU objdump -Mintel -dw
ranges. Python uses the parent static interpreter, seed 2003908, with
its FDE, relocation, panic argument and call checks. Only the independent
Rust harness runs natively (rustc --edition=2024 -O). No node execution.

## Evidence

Event FDE [0x2d301b0,0x2d3082e), ELF VAs. For a selected key,
0x2d302be tests tag 200. The 64-bit BT at 0x2d302ef selects from
0x07fc02f9 using the low six bits after the sign-dependent selection.
The nonnegative fallback is bit 2. A clear bit takes 0x2d30419.
For a set bit the slot call at 0x2d30347 receives event +8.
The test at 0x2d30352 branches on failure to 0x2d307a2 and
the panic slot at 0x2d307c1. The successful path joins the converter
at 0x2d30479 as documented in ../converted-journal/.

## Implementation and comparison

Previously event_quantities assumed formatting success and the journal
required a preselected converted event. SideTwoAccounts::journal_tag200
in src/node115-spot-scalar-conversions/src/indexed.rs now gates a lazy
formatter on lookup and bit selection, forwards the original word and
passes successful text to journal_conversion. DisplayPanic represents
the native diverging edge. Continue stops at the continuation handoff.

## Results and limitations

385/385 exits agreed. Exercise all 64 low indices with upper bits
zero, sign only and all ones for both formatter outcomes, then one
absent key. The interpreter observed 320 bypasses, 32 panic stops,
32 conversions and one miss. Rust checks callback invocation and word,
append count, retained text, key and source removal. An empty pair
table on formatter error detects premature metadata access. Changing
the expected exit for word zero to conversion fails the comparison.

The interpreter stubs formatting, conversion, removal and continuation.
The store checks are Rust integration controls. The wrapper repeats a
stable lookup on success. Formatter internals, panic unwinding, whole
function bytes, two-build comparison, helper and relocation closure
remain open. No gate or window registration requested. Next resolve
the concrete Display slot implementation and its text for selected words.
