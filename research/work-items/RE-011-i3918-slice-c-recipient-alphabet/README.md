# RE-011 #3918 / #11363: recipient decoder alphabet and mode boundary

Component: EVM closure, Slice C; agent bx_kg44v4m7_agent-3. Sole target:
Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust. Source baseline de1cbe07b. Static inspection only.

## Bounded question and overlap

The latest available ownership census at origin/main lists 0x44daf80 as open:
“recipient text to 32 bytes (0x-hex or another encoding)”. The prior
RE-010-i3924-action-dispatch-ownership-evm-guard-cone packet resolves its GOT
slot in three action handlers, but does not identify that other encoding.
This packet identifies the referenced alphabet and follows the decoder call
chain. No ownership row, imported evidence or byte registry is changed.

Inspected fp-evm.json, the ownership verdicts and README, the guard-cone
packet, and #11363's data-object summary. The latter already reports broad
shared-data comparisons; its compressed inventories are unavailable locally
(the Git objects are LFS pointers). Consequently these 186 bytes are explicitly
**not additive coverage**, and no newly recovered FDE or registry bytes are
claimed. This packet supplies a reproducible source-to-table comparison tied
to the previously unnamed recipient mode, not a discovery claim for Base58.

## Observations

All coordinates are original ELF virtual addresses. The actual .eh_frame FDE
is 0x44daf80..0x44db1c4. The verifier retains its digest and checks instruction
boundaries. The function tests ECX; zero branches to 0x44db045. The nonzero
branch loads 0x7d3118 into R8, calls 0x3d9e6a0, and later requires a decoded
length of 32. The intermediate helper calls through slot 0x64e1aa8, whose
R_X86_64_RELATIVE addend is 0x161b4d0. That decoder indexes its table through
R9, rejects 255, and multiplies accumulated byte values by 58.

At .rodata 0x7d3118..0x7d31d2 the first 128 bytes are an ASCII inverse lookup:
255 for invalid characters, otherwise the digit rank. The next 58 bytes are
`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`.
This identifies the Bitcoin-style Base58 alphabet; 0, O, I and l are excluded.
The independently authored Rust computes the inverse table at compile time
from the ordered alphabet. It does not read the node or embed target operands.

On the zero-mode path the function checks lowercase `0x`, skips two bytes,
and rejects suffix lengths greater than 64 before formatting and decoding.
Success writes tag 0x1a2 with 32 bytes at result+2; failures write tag 0xbb.
These are native layout observations, not recovered Rust variant names.
Hex padding, malformed UTF-8, full allocator and error behavior are not
established by these selected checks.

## Implementation and comparison

verify.py compiles alphabet.rs twice with rustc +1.95.0, --crate-type lib,
-O, --emit=obj. It extracts the 186-byte RECIPIENT_ALPHABET ELF symbol and
requires zero relocations against that section. Both compiler outputs equal
the entire selected target table: 186 raw-equal bytes, zero masks and zero
non-relocation differences. No data placement or final-link identity is claimed.
The table extent follows the compiled type and decoder layout; it does not
establish surrounding section boundaries or exclusive ownership.

Six controls reject swapped alphabet digits, an incorrect invalid sentinel,
and one-based digit indices (all independently compiled Rust), plus truncation,
a one-byte shifted target window, and a corrupt invalid-character entry.
records.json preserves exact checked instruction bytes and comparison hashes.
No captured code is executed; only rustc and static readers run.

## Reproduce / evidence

From the repository root, Python 3.12 with pyelftools, Capstone 5 and pytest:

```sh
python3 research/work-items/RE-011-i3918-slice-c-recipient-alphabet/verify.py --rebuild
python3 -m pytest -q research/work-items/RE-011-i3918-slice-c-recipient-alphabet/test_rebuild.py
```

--rebuild always compiles twice and compiles the three wrong variants;
--record additionally writes records.json. Default verification only writes
ignored work/agent3/recipient-alphabet. offline.log retains actual output.

Change types: non-ui
Proof of change: the unnamed mode now has a checked alphabet, radix and call
chain, and a source-built data comparison, independently of prose labels.
Runtime logs: offline.log. No runtime, benchmark or hardware claim.

## Remaining gaps

Zero gates changed; zero new registered FDEs or byte credits. Function ownership
remains inferred: shared recipient parsing can serve exchange and EVM callers.
This does not prove complete decoder semantics, helper equivalence, all table
users, section placement, the full EVM denominator or whole-ELF identity.
Next question: recover the zero-mode formatting operation and compare its
padding and invalid-input boundaries against compiled Rust.
