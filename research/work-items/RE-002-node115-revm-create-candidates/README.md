# RE-002 · revm CREATE and CREATE2 handlers (unmatched same-extent candidates)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency-tagged (`component: evm`, `dependency: vendored-crates`); no first-party credit.

## Result (partial)

| FDE | Bytes | Raw-equal | Relocations | Non-relocation bytes that differ | Instance |
|---|---|---|---|---|---|
| 0x4f07460..0x4f07ada | 1,658 | 1,542 | 22 | 29 | `instructions::contract::create::<true>` (CREATE2), table slot 0x649f648 |
| 0x4f07ae0..0x4f08082 | 1,442 | 1,332 | 22 | 24 | `instructions::contract::create::<false>` (CREATE), table slot 0x649f620 |

Both bodies are **not** matches. They are unmatched same-extent candidates: the compiled bodies of unmodified
[revm-interpreter 41.0.0](https://crates.io/crates/revm-interpreter/41.0.0) have exactly the node lengths, every relocation
field binds one target consistently, and the remaining differences are:

- the SHANGHAI test on the spec byte (interpreter +0x1a9) is `cmp 0xa; jb` in the build and `cmp 9; jbe` in the node
  (same branch target, same meaning);
- two short cold blocks (`mov rax, -1; jmp` and the block after it) are laid out in the other order, which also changes
  the displacements of the branches into them.

Relocation fields stay masked; none were filled from the target.

## Source

The harness is the committed, unchanged harness of
[RE-002-node115-revm-journal-entry-revert](../RE-002-node115-revm-journal-entry-revert/harness/) (revm 41.0.0, rustc 1.95.0,
thin LTO, default release codegen units, cdylib). It holds 4 copies of each instance in one unit; verify.py requires that all
copies of one size are the same body after symbol-hash normalisation. The packet
[RE-002-i11389-revm-optional-cfg](../RE-002-i11389-revm-optional-cfg/) observed the same two differences with its own harness.

## Ownership (observed)

Each FDE is the target of a RELATIVE relocation in its opcode slot of the 0x649eea0 instruction table (0xf0 CREATE,
0xf5 CREATE2), and the compiled symbol names `revm_interpreter::instructions::contract::create`.

## Unknowns

- What makes LLVM choose `cmp 9; jbe` and the other cold-block order in the node. Codegen units 3 and 6 and the
  thinlto-std-vendor-census harness (revm 40.0.3: 1,455 / 1,653 bytes) are further away (run notes, not reproduced here).

## Files

- `verify.py`: checks records.json and compiled.bin against the target and runs 5 controls; `--write` / `--rebuild`
  rebuild with cargo; `--register` writes `research/byte-windows/dep-vendored-revm-create.json`.
- `compiled.bin`: the two compiled object bodies; `records.json`: comparison, differing offsets, relocations, operand targets.
- `offline.log`: commands and outputs. Test: `tests/test_revm_create_candidates_115.py`.
