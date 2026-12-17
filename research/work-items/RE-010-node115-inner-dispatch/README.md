# RE-010 · Direct and timed inner action switches

The target is Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All target reads are static. Only the independent Rust test executable runs.

## Question

Can the independently authored typed switches in `src/action-dispatch/src/dispatch.rs`
reproduce the complete direct and timed functions when the four user copies
have explicit lifetimes? The earlier
[three-switch build](../RE-010-node115-dispatch-switches/README.md) left both
inner bodies 120 bytes short. The patches here apply to temporary copies of
the crate source, the roots and slots in that packet. They preserve its
original negative results, its central function and the public API.

## Results

| Function and FDE range, end excluded | Table | Previous size | Current and target size | Raw equal | Equal outside relocations |
| --- | --- | ---: | ---: | ---: | ---: |
| Direct `0x2bdbaa0..0x2bdcb65` | `0x60a360` | 4,173 | 4,293 | 3,919 | 3,899 / 3,901 |
| Timed `0x55f99b0..0x55faa79` | `0x927b08` | 4,177 | 4,297 | 3,945 | 3,903 / 3,905 |

Both remain **unmatched**. Each has two unequal bytes in a local branch
displacement. No byte count or gate is advanced. These are complete FDE
comparisons, including the cleanup paths. Each Rust object has 91 PLT32,
five GOTPCREL and two PC32 relocations with addend -4. Only those 98
four-byte fields are masked per function. Every field is checked separately
against a linked destination. Recursion has no relocation and stays in the
comparison. All 184 table entries have the correct relative offsets. On
each arm, the argument preparation, bypass paths, first call offsets,
method names and destinations agree without stack renaming. Two stake
deposit arms share a call. The target and source switch bodies have 90
distinct callees each, including recursion.

## Which branch differs?

After arm 75 calls its handler, both bodies compare the result with
`0x1a2`. The unequal branch jumps on success to one of two copies of
`mov al, 0xe`. Each copy immediately jumps to the same tag store
`mov byte ptr [rsp + 0x70], al`. The verifier follows the edges and
checks the two instructions at both destinations. The addresses in the
Rust column use the target FDE start as the comparison base.

| Instruction | #115 destination after arm 63 | Rust destination after arm 64 | Shared store |
| --- | --- | --- | --- |
| `0x2bdbdd9` | `0x2bdcb27` | `0x2bdc0e7` | `0x2bdc94a` |
| `0x55f9cd5` | `0x55faa3b` | `0x55f9fe3` | `0x55fa85e` |

The probe borrows explicit sender copies for arms 41, 47, 63 and 74,
uses early exits for the amount and send checks, and requests a cold
success edge for the send. This is a code generation experiment. The
observations cannot establish Rust source annotations, actual branch
frequencies, original build flags or the internals of opaque callees.

## Offline replay

Run at the repository root with rustc 1.95.0, GNU patch, Python and Capstone
5.0.7. `records.json` includes the compiler identity, exact flags, target
and source hashes, all jump offsets, linked slots, raw differences and
relocations. `rebuilt.hex` contains only the two Rust bodies in table order.

```sh
python3 -B research/work-items/RE-010-node115-inner-dispatch/verify.py
(cd research/work-items/RE-010-node115-inner-dispatch && sha256sum -c MANIFEST.sha256)
```

The verifier builds twice in separate directories with optimization level
3, overflow checks and LLVM `--tail-merge-size=2`. It checks stable symbols,
bodies, table offsets and relocations, and runs the five switch tests from
the original roots. Each function has 104 negative controls. Changing any
of the 98 masked fields must fail the separate reference check. Changing
the local jump or either success tag must fail the edge checks. Changing
the entry, recursion or last indirect call opcode must leave a new
unmasked difference. The output is in [replay.log](replay.log).
