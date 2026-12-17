# RE-012 · Numeric sampler key in the linked runtime

Issue #3927, node-runtime. Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `51380396669285a5593aaed6525116922d3c9dec`. All addresses are linked
ELF virtual addresses. This packet adds one first-party window in
`fp-node-runtime.json` and two evidence hashes in the registry index.

## Evidence

Change types: non-ui

Proof of change: The [sampler study](../RE-012-node115-step-samplers/)
compared a relocatable object. The numeric callback was absent from the
registry at this base. Here the exact `BeginBlockKey` declaration and
Display implementation from [steps.rs](../../../src/node-runtime/src/aux/steps.rs)
are compiled via driver.rs in two fresh directories. The linked function
and the #115 FDE at `0x44e99a0..0x44e99da` are both 58 bytes. The sampler
host at `0x4da5d60` loads its callback at `0x4da5de1` from relative slot
`0x64eaaf8`. The mapping to an unsigned decimal step key is supported by
the dereference of the saved word, the decimal digit table and the matched
formatting path. The original source type name remains inferred.

| Field offset | Instruction and ELF kind | Compiled | #115 |
| --- | --- | --- | --- |
| 19 | lea rax, PC32 | 0x16620 | 0x46dd620 |
| 38 | lea rdx, PC32 | 0x931e | 0x43b857 |
| 49 | call indirect, GOTPCREL | 0x50f20 → 0x13330 | 0x64df6f0 → 0x1680500 |

The first pair is a complete 249-byte reference Display witness with
241/241 non-relocation bytes equal. Its two references resolve to the 200
digits from 00 through 99 and the Formatter::pad_integral slots. The
second pair contains the format template c0 00. The final pair resolves
through R_X86_64_RELATIVE to raw-identical 448-byte core::fmt::write bodies.
The stripped node's instruction forms and decoded destinations establish
operand classes. Original static linker relocation records are absent.
The rebuild's .rela.text records are checked including section-symbol
addends. records.json retains elf_addend verbatim and reports the equivalent
-4 PC bias relative to the resolved symbol plus its section offset.

Test results: 46/58 bytes raw equal, 46/46 equal outside the three
four-byte operands. All 116 single-bit flips (one per byte on each side)
were rejected. Unit tests also cover substituted relocation kind, missing
field, truncation and redirected operands. No compiler bytes were changed.
compiled.hex contains only the unchanged linked callback. No credit for
the helpers, the sampler owner, or the unsuccessful peer greeting probe
at 0x2cd8270, where a five-argument reserve build still differed in register
allocation. No gate change. Unwind equivalence, transitive pad_integral
dependencies, the wider runtime and the full denominator remain open.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
contain the two-build result, compiler command, hashes and raw comparisons.
The probe uses only the rustc 1.95.0 sysroot, edition 2021, one codegen
unit, ThinLTO, optimization level 3, checked overflow and --emit-relocs.
No allocator selection is inferred for the node from this callback.
Only independent tests execute. No captured program is run.

## Replay from the repository root

```sh
p=research/work-items/RE-012-node115-runtime-low-sampler-key
python3 "$p/verify.py"
python3 -m unittest tests.test_node115_runtime_low_sampler_key
(cd src/node-runtime && CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --test step_samplers)
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next question is whether the peer greeting's first capacity comparison
can be reproduced while retaining all three correct reserve calls.
