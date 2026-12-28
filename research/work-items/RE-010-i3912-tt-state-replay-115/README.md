# RE-010 #3912 · TT state replay with nonempty settings

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The Rust implementation landed at 4e06c9d011a. This comparison follows
68c929d65f0. All fixtures are synthetic. No captured code runs.

## Evidence

Change types: non-ui

Proof of change: The [earlier static walk](../RE-010-i3912-global-reference-oracle-115/)
checked which paths reach the commit. The [interpreter](state.py) now
also reads the common configuration and every override after each vote,
including refusals. It enters 0x28cd7a0, 0x538cd30 and 0x5397b50 at their
FDE starts with word 109. All 90 runs reach a return. The copies agree
on [all 30 results](states.tsv). Only the 14 successful cases visit
0x42096d0. Each reversal of a bound branch in 0x46c83b0 changes a result.

The common fields start at clearinghouse +0x1c0 with interval 44, value
0.25, mode 2 and flags 0 and 1. The map at +0x1a0 initially contains
scalar 1 and key (1,1), both with interval 11 and value 0.75. The two
different initial records distinguish preservation, field updates and
whole-row replacement. For example, changing only the scalar interval
to 12 clears its other fields. Setting the common interval to 0 leaves
the common value at 0.25. These starting values are test inputs.

Input settings in the table use n, r, k, c, m order with dashes for
absence. Common output and overrides use the same order with binary64
bits in hex. Omitted flags have tag 2 and omitted mode tag 3. A key with
a dot is a market tag and asset number. The synthetic names are A, B, C
and 50 copies of π. Only logical records are compared, sorted by key.
The interpreter skips unused bytes of absent options and key padding.

Test results: [the exchange test](../../../src/exchange/tests/tt_state_replay_115.rs)
decodes each input in both container modes, applies it and merges the
common changes with the given starting configuration. All 60 status,
numeric detail and state comparisons pass, including exact binary64 bits.
The decimal just below one with 17 nines rounds to one and gives 0x155.
Unknown names, malformed decimals and late scalar failures preserve
existing overrides. The first comparison sorted rendered key-value strings
in Rust and keys in Python. The test now sorts by keys on both sides.

Runtime logs: [offline.log](offline.log) includes both the original
comparison failure and the final suite. Replay uses the existing [vote
rig](../RE-010-i3912-global-hl-only-perps-115/) with its allocator, copy
and comparison hooks. The integer-to-double helpers use the existing
signed and unsigned 128-bit conversion hooks. The interpreter follows
0x63f0080 for integer powers and the actual decimal and range paths.
Panic hooks halt. No host floating-point environment equivalence,
unknown-name string comparison, tree representation, genesis values,
live price integration, unwind equality, owner change or gate claim.

## Replay

```sh
p=research/work-items/RE-010-i3912-tt-state-replay-115
python3 "$p/state.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline --test tt_state_replay_115
```
