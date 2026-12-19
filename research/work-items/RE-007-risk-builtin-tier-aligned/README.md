# RE-007 #3916 · Full-length comparison of the built-in tier initializer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Reference checkout 08a527ddcc. The RELATIVE
relocation at 0x64fb8f0 selects **0x38dfb50..0x38e00fa** (exclusive),
a single 1,450-byte FDE. The object cell's relocation selects a whole
1,450-byte FnOnce symbol with its own FDE.

| Comparison | Equal | Total |
|---|---:|---:|
| Raw bytes | 1,379 | 1,450 |
| Outside 14 four-byte ELF RELA operands | 1,375 | 1,394 |

**Unmatched.** All 19 remaining unequal bytes are in three pairs of
instructions executed in a different order. None are masked or moved
in the comparison. The parsed range, CFA program, CIE, personality,
LSDA and types agree. All six protected calls and their landing pads
coincide. The five direct Rust callees agree outside their own relocation
fields and have equal parsed unwind records in the same build.

## What changed

The [first comparison](../RE-007-risk-builtin-tier-init/) has the
normal-path induction for 255 row replacements and the seven LSDA
rows. Its object had 1,467 bytes. The [callee experiment](../RE-007-risk-builtin-tier-callees/)
used four codegen units and retained a second deque shrink caller.
It gave a 1,483-byte initializer. Here [margin.rs](margin.rs) constructs
the row before insertion, separates the vacant entry operation and
collection, and returns the consuming iterator through an infallible
Result. This last choice is a compilation experiment. No evidence
establishes an original Result API. The unused error case contributes
no failure path. The new code materializes the iterator with SETNE at
+0x179 and unconditional payload stores, and uses the node's 0xc8
stack offset for the array. The original source and build graph remain
unknown.

[tiers.rs](tiers.rs) uses the same sort implementation as the earlier
probe. It declares leverage, deduction and upper bound in that order
with Rust layout. Compile-time checks enforce the observed offsets
24, 16 and 0 and the 32-byte size. Under these conditions the three
stores at +0x116..+0x136 match exactly, including their order.
The checker repeats the first comparison's normal-path checks on both
bodies. This layout is specific to the pinned compiler and target.

## Difference analysis

All offsets below are hexadecimal relative to 0x38dfb50. The object
reverses the order within each listed group. [compare.py](compare.py)
checks the exact instructions on each side, register access sets with
subregister aliases, instruction boundaries and
absence of interior branch or landing pad targets. Each group has the
same length on both sides. [records.json](records.json) retains the
actual byte sequences, access sets, complete relocation list, every
unequal offset and the two unwind records.

| Half-open group | Node operations in order | Effect on normal completion |
|---|---|---|
| 0x21f..0x224 | Copy R13 into RAX, then XOR EDI with itself | RAX gets R13, RDI becomes zero. Only XOR writes flags. |
| 0x233..0x23b | Move zero into EAX, then R13 into RDI | RAX becomes zero and RDI gets R13. Both MOVs preserve flags. |
| 0x3e4..0x3ec | Same pair as +0x233 | Same independent writes before the decrement. |

This interpretation assumes a valid stack, ordinary nonvolatile memory
and completion of each group. It does not establish intermediate state
at arbitrary PCs or fault ordering. All three pairs are in the
old-tree cleanup path. The zero-capacity invariant from the first
comparison bypasses them on normal construction.

The checker decodes both complete extents, including each branch,
and pairs all ELF operands at identical offsets. It checks the two
constant references, GOT and data addresses, direct PLT32 destinations,
the imported memcpy name and the five direct Rust definitions. Only
the recorded PC32, PLT32 and GOTPCREL fields enter the mask. Mutation
controls flip the first byte of each group, a row store, the byte just beyond the
first pair, and a branch displacement. Each must fail. The listing in
[offline.log](offline.log) uses zero-based disassembly. Destinations in
the record are node VAs.

## Replay and limits

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12, Capstone 5.0.7,
pyelftools 0.33. Run from the repository root with a fresh build
directory. The linker is a no-op. Only the initial export used --write.

```sh
p=research/work-items/RE-007-risk-builtin-tier-aligned
taskset -c 0-3 bash "$p/build.sh" work/tier-aligned
python3 -B "$p/compare.py" work/tier-aligned > work/tier-aligned.log
cmp "$p/offline.log" work/tier-aligned.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
make verify catalogue-check
```

This registration replaces only the earlier extent mismatch under the
same risk ID. Use the new registration command for the current registry.
The prior packet, raw differences and pins remain available. No helper
windows are added. Scheduler and source choices, transitive helper
identity, dynamic implementations, global placement, exact unwind
encoding and whole-component identity remain open. No gate changes.
