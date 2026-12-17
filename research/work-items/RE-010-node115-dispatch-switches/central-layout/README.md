# RE-010 #3924 · Linking the central action switch

Component action-dispatch, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and Rust sources at 5c03735e278e53d954361ab5686127631f058399.
Can the existing Rust object reproduce the complete router and its table
under the recorded layout? Static offline comparison only.

## Reproduce

From the repository root with Python, Capstone 5.0.7 and rustc 1.95.0
(edition 2021, opt-level 3, overflow checks enabled), run

```sh
p=research/work-items/RE-010-node115-dispatch-switches/central-layout
python3 -B "$p/link.py"
objdump -d --start-address=0x63f0a50 --stop-address=0x63f0a60 artifacts/node/115/hl-node
readelf -Wr artifacts/node/115/hl-node | grep _Unwind_Resume
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write to regenerate both hex files and bindings.json. The parent
verifier builds roots.rs and slots.rs twice including five Rust tests per
build. Its records.json retains the unlinked relocation list and arms.tsv
the individual transfer VAs. offline.log records source hashes and results.

## Evidence

Change types: non-ui

Test results: Both builds agree. The original object matches 2,355/2,661
bytes. After layout all 2,661 bytes match at ELF VA [0x2bda7c0,0x2bdb225)
and all 368 table bytes match at [0x609f00,0x60a70). One raw-equal FDE,
zero normalized-only or unmatched in this experiment. No masks.
Wrong Noop binding, swapped feature slot and last-cell corruption differ.

Proof of change: link.py pairs wire names with router.rs handler addresses
by index and uses the parent switch layout for shared symbols. Before
reading the target it evaluates S+A-P for 97 PLT32 calls, two GOTPCREL
slots and one PC32 table reference plus 92 PC32 cells from the object.
Every handler has an exact FDE start. RELATIVE slots 0x64e1028 and
0x64df4c0 resolve to FDEs 0x1562120 and 0x1680cab. The unwind PLT stub
jumps through JUMP_SLOT 0x64ee178. No captured code ran.

Runtime logs: [offline.log](offline.log) includes the raw hashes and PLT check.

## Limits and registration

The layout is conditional on earlier #115 observations including callee
addresses. This does not independently predict link order or reproduce
callee bodies, dynamic binding at runtime, exception tables or the whole ELF.
Propose replacing node115-fp-action-dispatch-central-2bda7c0 with
central.hex (hex offset 0, no masks) retaining the previous candidate.
Table data adds no code credit. No gate requested. Next check the two
other aligned 92-way switches and their outgoing references.
