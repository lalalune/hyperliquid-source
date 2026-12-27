# Five unmatched action handlers on node #115

RE-010, #3924. Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [binary inventory](../RE-010-node115-action-dispatch-binary-inventory/open.tsv)
lists five handlers and two group selectors. This packet supplies complete
Rust object comparisons for the five handlers. **All five lengths differ.**
The registry keeps both extents and hashes, without padding, truncation,
aligned-byte credit or gate changes. The two group selectors have separate
[comparisons](../RE-010-i3924-group-reloads/).

| Action and layout | Start | Node bytes | Object bytes | Compiler fields |
| --- | --- | ---: | ---: | ---: |
| Trailing stop, central | 0x285d440 | 3267 | 3359 | 37 |
| Trailing stop, timed | 0x514a080 | 3015 | 3097 | 29 |
| Trailing stop, recording | 0x514ac50 | 3015 | 3097 | 29 |
| Liquidation, timed | 0x523e710 | 4188 | 4176 | 44 |
| Liquidation, recording | 0x523d6b0 | 4188 | 4176 | 44 |

## What the compiler reproduces

[handler.rs](handler.rs) follows the [trailing-stop analysis](../RE-010-node115-trailing-stop-handler/).
It models the guard, cloned action, size conversion, activation before retracement,
and request fields. The central probe requests clone inlining. The other two keep
the clone separate. The layout uses padding for unknown state. The classifier,
parsers, price conversions and continuation are unresolved Rust declarations.
They specify call shapes only. The probe cannot run and is never linked.
The adapted [error model](../RE-010-node115-dispatch-low-asset-scopes/lib/err.rs)
supplies storage, drop complexity and the result niche. The injected variants and
auxiliary payload types are hypotheses.

The liquidation probes reuse the [central sources](../RE-010-i3924-ad23-liquidate-handlers/).
Both outer layouts call one admission helper twice. The probe passes the same
state to both calls and keeps admission out of line. It uses ordinary tree and
asset iteration. The earlier model's resolver and trade stand-ins remain
stand-ins. [build.py](build.py) checks all substitutions and uses the central
packet's allocator declarations for both actions.

The compiler and target each access the enabled byte, the DEX vector and
its length and pointer in all three trailing-stop layouts. Liquidation has two
sets of three DEX accesses per outer layout. The replay checks all 24 paired
displacements at separate object and target instruction locations. The recording
layout shifts them by 0xb70. Within each Rust sibling pair only those displacement
bytes change. The source field lists are object offsets, never shared masks.
These observations support the context layout. Instruction scheduling, register
choices, code lengths, callee identity and full behavior remain unresolved.

## Comparing the target copies

| Pair | Timed | Recording | Differing bytes | Same reference targets | Specialized calls | Exception call sites |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Trailing-stop handler | 0x514a080 | 0x514ac50 | 74 | 32 | 1 | 10 |
| Order-book continuation | 0x5569000 | 0x5568a80 | 84 | 35 | 3 | 17 |
| Liquidation handler | 0x523e710 | 0x523d6b0 | 111 | 43 | 3 | 24 |

The trailing-stop wrapper and switch calls are 0x2c0c31e and 0x2bdcade for
central, 0x54f65c0 and 0x55fa9f2 for timed, 0x5545900 and 0x55fbac2 for
recording. The timed and recording handlers forward to their respective
order-book continuations at +0x97d. Both test status 0x1a2 and write tag 6
on success. In the liquidation handlers the calls with fields +0x57 and
+0xb35 use the same destination within each layout. That destination changes
from 0x51a5e50 to 0x51a60b0 across layouts. The third specialized call has
its field at +0x1f2.

The verifier checks each reference opcode and signed displacement, including
the trailing immediate of SHUFPD. It checks all other bytes directly and
compares unwind records except function start, FDE address and LSDA address.
This is target-to-target evidence. Distinct paired callees need their own checks.

## Reproduction

From the repository root with the pinned artifact as data, Rust 1.95.0 and
its x86_64-unknown-linux-gnu standard library installed

```sh
p=research/work-items/RE-010-i3924-handler-layouts
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_handler_layouts_115.py
```
