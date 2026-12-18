# RE-001 / #11390 / #3929: 0x1cb18b0 insertion layout

Component: foundation / generic rust-alloc BTree insertion. Node #115 Linux
x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fa` (full revision in measurements). Only this new packet changes.
No acceptance gate or byte coverage is requested. Authored probe and replay: MIT.

## Question and result

Resolve the earlier residual census's combined K+V size of 88 into separate
sizes for the three 5,408-byte insertion FDEs starting at `0x1cb18b0`,
`0x34b9ef0`, and `0x4c4b110`. Direct target instruction checks establish a
40-byte stride at node offset `0x218` and a 48-byte stride at offset zero.
The independent `BTreeMap<Key([u64;5]), Value([u64;6])>` build corroborates the
key/value assignment and offsets. The caller at `0x26dcb60` supplies the
40-byte key from the entry and the separately supplied 48-byte value.

Observed target constants:

| Field | Value |
| --- | ---: |
| Key stride / array offset | 40 / 536 (`0x218`) |
| Value stride / array offset | 48 / 0 |
| Length field offset | 978 (`0x3d2`), word access |
| Capacity | 11 |
| Leaf allocation | 984 (`0x3d8`) |
| Internal allocation | 1,080 (`0x438`) |
| Allocation alignment on failure path | 8 |

The two index formulas are `(i + 4*i)*8` at `0x1cb1957..0x1cb1966`
and `(i + 2*i)<<4` at `0x1cb1a5c..0x1cb1a64`. The replay checks their
original instruction bytes at the same relative offsets in all three FDEs.
It also checks the allocation alignment instruction. No operand masks are used.
The layout is consistent with 528 value-array bytes, an 8-byte parent field,
440 key-array bytes, two 16-bit metadata fields and final padding. Field names
other than the array/length interpretation remain inferred. Individual K/V
alignment is not uniquely established: both tested alignments 4 and 8 produce
these offsets. Exact nominal types and niche/drop semantics remain unknown.

## Independent candidates and retained negatives

Rust 1.95.0 / LLVM 22.1.2; ThinLTO, opt-level 3, one codegen unit, PIC,
unwind panics, save-temps. Six serial cdylib builds use only the published
standard library. There is no fabricated application Cargo graph. Two exported
users exercise `entry(...).or_insert(...)` and `insert(...)`.

| Candidate (key/value sizes, alignment) | Emitted insert_entry bytes |
| --- | ---: |
| 40/48, 8 | 3,811 |
| 48/40, 8 | 3,742 |
| 32/56, 8 | 3,746 |
| 40/56, 8 | 3,859 |
| 40/48, 4 | 3,811 |
| 40/48, 8, artificial value destructor | 4,655 |

The first candidate contains all four target constants above; instruction sites
and full compiler-body hashes are retained in measurements. The compiler inlines
our insertion recursion into `VacantEntry::insert_entry`; it does not emit a
separate comparable application `insert_recursing` body. A same-named 542-byte
precompiled gimli helper was excluded after inspecting its demangled identity.
Thus these are layout corroboration and negative code-generation results, not
six equivalent semantic extents. Zero full target matches, zero normalized
matches, and no aligned-byte credit are claimed for the three target FDEs.
The artificial destructor is an experimental control, not reconstructed target
cleanup. Target cleanup includes indirect destructor calls; the prior census
also points to `0x1c54950`. That callee and the original niche representation
are not recovered here. Size alone is insufficient to reproduce this body.

## Evidence and replay

From repository root:

```sh
make doctor verify > work/w3-doctor-verify.log 2>&1
python3 research/work-items/RE-001-i11390-r6w03-btree-insert-layout/replay.py
(cd research/work-items/RE-001-i11390-r6w03-btree-insert-layout && sha256sum -c MANIFEST.sha256)
```

`measurements.json` contains exact compiler commands, tools, the source revision,
FDE hashes, candidate hashes, disassembled constant sites and controls. `raw.txt`
is a bounded Capstone export with original bytes and ELF virtual addresses;
it is not a whole-function decompilation. The replay authenticates the entire
input, decodes actual `.eh_frame` FDEs, requires complete disassembly of the
three extents (16,224 bytes), checks the original instructions, and rebuilds all
six independent candidates. It compares rebuilt candidate records to the saved
ones and writes transient outputs only under ignored `work/r6w03-btree-layout`.
Compiler output is not executed. Build parallelism is one.

Seven one-byte corruptions and seven shifted instruction starts are rejected.
The recorded baseline `make doctor verify` passed. Final replay and manifest
results are in `checks.txt`. The coordinator handles the full suite/catalogue.
No inventory or literal analysis is modified; `make reproduce` is not used.

## Limits and next question

This resolves separate key/value sizes and narrows the layout search. It does
not recover application type identity, drop glue, comparator behavior, original
inlining decisions, call/data/relocation closure, LSDA equivalence, or whole-ELF
identity. The next bounded question is which 40-byte key and 48-byte value
niche/drop representations reproduce the observed cleanup and keep recursion
out of line. Existing census negatives are preserved; no shared registry,
source or generated catalogue is changed.
