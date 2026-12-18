# #3928: TokenDelegate low-VA ABI candidate (unmatched)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: staking; worker `bx_wcpz3wf6_agent-2`, Slice A. Source base:
`6e5925fab0`. Intended files: this packet only plus regenerated catalogue output.

## Bounded question and result

Can an independently authored Rust wrapper reproduce the request ABI of
`0x2c68bb0..0x2c68e80` for every raw action-kind byte, and does it reproduce the
whole FDE? **The request test passes for all 256 non-self kinds; the whole-body
comparison fails (713 versus 720 bytes). Zero FDEs and zero bytes are credited.**
The registry was checked across all shards before work: this FDE had no window.
No registry or component gate is changed.

This is a reproducible compiler experiment following the semantic observations
in `RE-008-node115-staking-delegation` and the instruction interpreter in
`RE-010-node115-token-delegate-lock-deadline`. It does not claim their previously
established decision table as a new discovery. The new evidence is a source-built
ABI candidate, exhaustive raw-kind comparison, and retained failed alternatives.

## Observations and inference

The target's request stores are at `0x2c68c69..0x2c68cce`, with mode at request+0,
payload +8, amount +16, time +24, user +36, validator +56, chain +76.
The candidate's C-layout request and u64 enum discriminant reproduce these offsets.
All five accessed Exchange offsets and the 112-byte, 16-aligned result layout are
asserted by the compiled check. These layout models do not identify original types.

For each raw kind 0..255, `verify.py` interprets the pinned target through the
existing interpreter with recording helper stubs, then supplies its observed
mode/payload to the compiled Rust test. The test checks both addresses, amount,
chain, and time. Kind 0 passes `(2,0)`, kind 1 with distinct addresses passes
`(0,0)`, and kinds 2..255 pass `(1,kind)`. Only reconstructed Rust is executed.
No captured code is executed, linked, transplanted, or called.

Both baseline builds produce identical body bytes and relocation records.
`candidate.hex` contains the unmodified compiler body; `records.json` preserves
all actual relocation entries. No relocation values are placed from the target.
The compiler's eight-byte 31557600.0 literal equals target VA `0x459058`.
`candidate.objdump.txt` and `target.objdump.txt` retain the disassembly.
The raw prefix difference count includes relocation fields and is **not** a
normalized score. The seven-byte extent difference prevents a qualified match.

## Negative controls and remaining gaps

Changing the unchecked payload to zero, changing the delegate mode, or shifting
the chain field each changes compiled code and fails the target-derived test.
The u8-payload and default-enum-representation variants retain their compiled
lengths and hashes in the record. None earns equivalence credit.

The local black-box error-drop function is a contract, not the target drop body.
All external helper declarations are unresolved contracts. In particular, the
candidate lookup uses an indirect call while the target uses a direct call;
no one-to-one callee-equivalence claim is made. Self-delegation, errors, cleanup,
and deadline behavior are not differentially exercised by the new 256-case
check. Prior deadline model tests are run separately and do not close these
candidate gaps. The original source types, compiler context, helper bodies,
unwind metadata and whole-component denominator remain unknown.

Next: recover the direct lookup call context and the request construction's
instruction scheduling; validate self-delegation and error paths before any
byte-window registration. Do not mask the current differences.

## Reproduce / evidence

From the repository root, on Linux x86-64 with Python 3 and rustc 1.95.0:

```sh
python3 research/work-items/RE-008-i3928-token-delegate-low-abi/verify.py --rebuild
cargo +1.95.0 test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test token_delegate_deadline
```

`--write` regenerates records and compiler bytes; it does not register them.
Exact compiler flags and version are in `records.json`. Transient builds go to
ignored `work/`. The source and helper models are independently authored under
MIT, using static observations and the cited repository evidence.

Change types: non-ui

Test results: `offline.log` records two identical builds, the 256-case compiled
check, three rejected source controls, two compiler variants, and existing
TokenDelegate deadline tests.

Proof of change: the packet converts a prose/layout lead into a rebuildable
Rust candidate and quantifies the remaining whole-FDE mismatch without byte credit.

Runtime logs: `offline.log` contains offline reconstruction tests only.

Repository checks: provenance/packet verification, catalogue-check, overlap check,
and reproduce passed. The targeted delegation Python suite passed. `make test`
was interrupted during early unrelated modules of its 3,092-module run; the full
suite is incomplete, not passed. Raw objdump whitespace is preserved.
