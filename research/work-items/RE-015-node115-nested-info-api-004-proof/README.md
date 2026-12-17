# RE-015 #3921 · Info API meta row to response

Worker nested-info-api-004, Linux x86-64 node #115 only. Tested over
`9bb25687dd3dbc774a2d3ac010f348e82793d54c` with `artifacts/node/115/hl-node`
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All changes are local to this packet.

## Question and prior evidence

What replaces the opaque `context_for(index, contexts)` at the
`src/info-api/identity/Cargo.toml` comparison boundary? Its handlers try
four length layouts and its model returns eight synthetic words. Neither
the black-box main nor the model is a production call path.
[Prior meta poll evidence](../RE-012-i3921-info-api-reference-placements/meta-polls/README.md)
already traces both callers, the row pointer and the helper address.
This packet follows the successful handoff through that helper's two
collector inputs, classifier argument and response layout.

## Observations

The verifier reads six .eh_frame records directly using the pinned CIE
encodings and decodes each full range in x86-64 mode. See [offline.log](offline.log)
for linked ELF VAs, unmasked body hashes and selected decoded instructions.
Three indirect calls require matching RIP addresses and RELATIVE addends.

At 0x297b760 the length below 101 path sends state+0x1330 to 0x446af70.
Success tag 0x1a2 forwards the +8 row word and state+0x90 to 0x2f18a60.
The latter saves these as r15 and r14. On normal return the handler copies
the 64 bytes from its stack to output+8 and installs the success tag.

| Handler output (half open) | Source on success |
| --- | --- |
| +0x08..+0x20 | 24 bytes from helper stack+8, destination of 0x2ee5820. Its input starts with row[+8] and that pointer plus 32 times row[+0x10], then zero and two row pointers. |
| +0x20..+0x40 | 32 bytes from helper stack+0x90, destination of 0x2eed5f0. Its nine input words at stack+0x48 depend on row offsets +0x30 through +0x48. |
| +0x40..+0x48 | Original row[+0x58] via r15 and helper output+0x38. |

At 0x2f18b90 the arguments are state+0xd8 (0x90 + 0x48) and
row[+0x58]. Slot 0x64e4ec8 resolves to 0x3c07600. The next instruction
overwrites rax. The last output word survives via callee-saved r15.
The [admission classifier](../RE-010-node115-admission-spot-classes/README.md)
independently supports interpreting that word as a token index. A field
name, serialized representation and absence of side effects remain unproved.

## Reconstruction and limits

`ranges.rs` reconstructs the second collector argument using integer
addresses. The ordinary branch looks like two slices of a circular buffer
with 72-byte elements. The target subtracts capacity at most once from
head. The Rust modulo expression assumes head below twice capacity,
count at most capacity, and representable addresses. Empty input resets
the start. A first word of 2^63 instead selects tag 0 or 1 according to
the second word. The meanings of these alternatives remain open.

`verify.py` evaluates decoded integer operations from 0x2f18ab0 up to
0x2f18b70 with synthetic row and stack memory. It follows actual branches
and models only flags consumed in this slice. It compares all nine words
against independent Rust for capacities 1..16, both head intervals, every
count 0..capacity, zero capacity and two sentinel cases. All 3,267 matched.
Both outcomes at four conditional branches were observed. A shifted
classifier addend failed binding. Flipping the scale bit at 0x2f18b27
changed two words in the wrapped example. No target code ran.

Coordinator lead: 0x2f18a60..0x2f18c00 (416 bytes, FDE 0x11bfddc)
had no overlapping catalogue window on the baseline. This is a semantic
slice only. Collector internals, unwind cleanup, full Rust body identity
and linked placement remain open. No membership, byte credit or gate change.

## Evidence

Change types: non-ui

Test results: From the repository root on Boat Linux AMD64, run

```sh
p=research/work-items/RE-015-node115-nested-info-api-004-proof
make doctor
make verify
python3 "$p/verify.py" > work/n4-replay.log
cmp "$p/offline.log" work/n4-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Proof of change: The replay checks the three response regions, call edges
and the Rust differential above. It uses Capstone 5.0.7, pyelftools 0.32
and rustc +1.95.0 with edition 2021. Only the packet Rust is compiled.
Runtime logs: [Compact static replay and negative controls](offline.log).
Full suite and integration checks remain with the reviewer.
