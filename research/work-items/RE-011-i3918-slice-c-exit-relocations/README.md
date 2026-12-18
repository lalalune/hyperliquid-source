# RE-011 #3918: unmodified Slice C exit dispatcher objects

Component: evm; dependency: revm-interpreter. Agent bx_kg44v4m7_agent-3.
Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: 862c4a7a0. Independently authored MIT Rust reused verbatim from
RE-011-node115-whole-evm-proof/dispatch.rs. No imported evidence is changed.

## Bounded gap and result

The prior packet left four registration candidates and constructed linked
comparison bytes with target helper placements. This packet preserves that
negative scope and registers only the two bodies sharing ONE helper destination:
RETURN at 0x4335960..0x4335971 and REVERT at 0x4335ad0..0x4335aed.
The current registry (root plus every listed shard) contained neither window.
The mapped inventory lists RETURN as an unclaimed bracketed residual and omits
REVERT. Opcode slots f3/fd provide a dependency attribution, not first-party
ownership. No new first-party FDE is claimed.

Two complete FDEs total 46 bytes: 38 raw-equal bytes, eight relocation bytes,
zero non-relocation differences. The saved bodies are untouched compiler
sections. No operands are placed, patched or borrowed from the node.
The compiler emits one R_X86_64_PLT32 relocation per body, addend -4,
referencing undefined symbol `finish`. The target operand decodes to 0x43354c0
in BOTH bodies, so the combined symbol-to-destination map is one-to-one.
These bodies contain no referenced literals or jump tables. The different
helper at 0x546bd10 is not silently treated as the same callee; its two thunks
remain unregistered by this packet. No callee implementation equality is claimed.

## Evidence and controls

verify.py hashes the whole ELF, reads actual .eh_frame extents, resolves VAs
through file-backed ELF sections, and compares each complete compiler section.
Only the four-byte compiler relocation fields are excluded from byte equality;
their decoded destinations are checked independently. records.json retains all
raw unequal offsets, body hashes, masks and symbol bindings. Six opcode-table
slots in .data.rel.ro are checked against R_X86_64_RELATIVE records at tables
0x6485ef8, 0x6486c60 and 0x649eea0. Table-consumer xrefs were established by the
prior packet (0x434571c, 0x433edfc, 0x4f00fe2); they are reused observations,
not new data-window coverage under #11363.

Two rustc builds produce equal extracted bodies and relocation records.
Nine controls reject an instruction mutation, a changed tail destination and
a truncated FDE for each body, plus independently compiled wrong memory offset,
fork threshold and exit-kind variants. Scratch variants live under ignored work/.
No captured executable is run. The exported functions use opaque pointers and
an unresolved finish boundary; they are comparison fragments, not a runnable VM.

## Reproduce

From the repository root, offline, Python 3.12 with pyelftools and pytest,
rustc +1.95.0 (59807616e):

```sh
python3 research/work-items/RE-011-i3918-slice-c-exit-relocations/verify.py --rebuild
python3 -m pytest -q research/work-items/RE-011-i3918-slice-c-exit-relocations/test_rebuild.py
python3 tools/byte_window_overlaps.py
make catalogue
make verify
```

Compiler options: --crate-name exit_dispatch --crate-type lib -O --emit=obj
-C relocation-model=static. No Cargo dependencies or fabricated graph.
--rebuild always compiles twice and compiles the three wrong variants;
--record explicitly regenerates records.json and bodies.bin. Normal verification
never writes tracked files. offline.log records actual verification results.

## Remaining gaps

No gate changes. Whole-component denominator, helper semantics, native ABI,
transitive calls, full data sections and final-link identity remain open.
The second helper's callers are observations only. Next question: establish
its distinct implementation and data bindings before qualifying its thunks.
