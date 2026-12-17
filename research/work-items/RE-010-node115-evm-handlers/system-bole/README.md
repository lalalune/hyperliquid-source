# RE-010 · SystemBole at all three dispatch sites

The only target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [registered build](../../RE-010-node115-system-bole-layout/README.md)
landed independently in `0d61db007`. This second Rust projection uses the
original guard conversion and makes the reservation stores explicit.
It includes the prior build and checks each individual byte mutation.
Both builds cover the same ranges. Only the upstream entries count.

## Recovered error layout

The [earlier build](../../RE-010-node115-evm-handlers/README.md) reproduced
the three extents with 13 residual bytes apiece. Two bytes encoded a
larger stack adjustment. The other eleven came from the relative order
of two disjoint stores. At 0x2c0be92 the node writes the error tag, a
zero word at +6, a zero dword at +2 and a qword at +8. Only the overflow
path establishes an amount in that last word. The projection keeps the
other values unspecified.

The [Rust probe change](guard.patch) groups the six reserved bytes in
one field and initializes its two parts in the observed order after
selecting the error. It applies only to the comparison harness. Only the
three arm 56 functions are measured. Shared probe types for other arms
are outside this comparison. No instruction bytes are supplied to the
compiler or inserted into the rebuilt functions.

| Switch | Complete FDE | Raw equal | Four-byte operands | Residual |
| --- | --- | ---: | ---: | ---: |
| Central | 0x2c0ba40..0x2c0bf9c | 1,319 / 1,372 | 14 | 0 |
| Direct | 0x29491d0..0x29492ec | 281 / 284 | 1 | 0 |
| Timed | 0x543a8a0..0x543a9bc | 281 / 284 | 1 | 0 |

The native guard checks the token before the amount. An absent amount
ignores the second amount word. The original and direct entries call
0x2c74e40 and the timed entry calls 0x560a550. Those callees receive no
identity credit here. The register and layout names remain inferred.

## Evidence

Change types: non-ui

Test results: At base `f0d7c9f8f7`, two separate locked release dependency
builds gave the same compiled bodies, symbols and operand records. The
[dispatch tests](../../RE-010-node115-dispatch-admission/freeze/tests.log) include
the absent-word and kind check. Replaying the prior source recovered
all 39 residual bytes. Both sets of differences are in [records.json](records.json).

Proof of change: [Verifier](verify.py) checks the original and patched
builds against exact FDEs and switch calls. The masks cover only 16
PC32, PLT32 and GOTPCREL fields. Each is checked against its operand,
source symbol and linked address. Each of 1,940 individual byte changes
must fail the comparison or alter the verified destination.

Runtime logs: [Offline measurements](comparison.log). Static parsing
and independent Rust compilation only. No captured executable ran.

```sh
p=research/work-items/RE-010-node115-evm-handlers/system-bole
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test evm_handlers
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
