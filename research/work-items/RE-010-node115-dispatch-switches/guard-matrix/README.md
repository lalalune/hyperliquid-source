# RE-010 #3924 • Inner dispatch guards and rejection payloads

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 50de6f8eb1b9e15181d2fb1273689749d5d5761c. Static non-UI evidence.

## Reproduce from the repository root

```sh
q=research/work-items/RE-010-node115-dispatch-switches/guard-matrix
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/replay.py"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Python 3, Capstone 5.0.7 and rustc 1.95.0 (59807616e), edition 2021,
opt-level 3 and overflow checks. Two independent object builds compare
both router bodies, jump offsets and relocations. No Cargo dependencies.
Only local Rust tests execute. No target execution.

## Evidence

The arm-calls comparison retained differing local jumps. Here the checker
follows both edges from tables 0x60a360 and 0x927b08 in the direct
[0x2bdbaa0,0x2bdcb65) and timed [0x55f99b0,0x55faa79) FDEs.
paths.json gives raw bytes, ELF VAs and Rust offsets. Each matrix.tsv
row specifies router, tag, input and bypass error (zero for a call).
Rows derive from the comparison operand, conditional jump and actual
edge reaching the word store at rsp+0x80. Bypasses write reply 15 at
rsp+0x70. Calls are followed only to the first handler boundary.

| Tag | Direct / timed branch VA | Bypass | Error |
|---|---|---|---|
| 61 | 0x2bdc38e / 0x55fa28a | unsigned [r12+40] >= 0xccccccccccccccc | 0x154 with original amount at rsp+0x88 |
| 63 | 0x2bdc206 / 0x55fa102 | mode byte at r15+0xb9a equals 3 (fallthrough) | 0x91 |
| 64 | 0x2bdc0d2 / 0x55f9fce | same mode equals 3 (taken) | 0x91 |
| 75 | 0x2bdbdb2 / 0x55f9cae | byte at r15+0x42ad equals zero | 0x92 |

## Implementation and limits

Previously the harness used a bool and five sampled modes on timed.
Replay adapts the temporary roots.rs state to a raw u8 and implements
send_enabled via a nonzero test. The dispatch.rs source is unchanged.
matrix.rs checks actual handler invocation counts via test-only hooks,
reply variants, amount preservation and one timing record. Each router
passes 768 byte cases and six withdrawal boundaries including bit 63
and u64::MAX. Fourteen total bypasses. Each of eight inverted branches
and eight corrupted error words changes the decoded vector. The unsigned
cutoff also distinguishes strict above from above-or-equal.

The comparison covers machine predicates for synthetic bytes. Reachability
of values above one in live state is unknown. Calls use success stubs.
No stack renaming for guard decoding, no byte credit, registration or
gate requested. Handler internals and whole-router layout remain open.
Next isolate why guarded successes duplicate the result conversion only
in the target default-layout comparison.
