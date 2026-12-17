# RE-005 #3929: complete peer-map VecWriter comparison

- Component: serialization; worker 4. No gate or registry edits.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `b2ebe0cd1` (full revision in validation.json).
- Complete FDE: ELF VA **0x5200490..0x5200806**, **886 bytes**.
- Result: **854/854 non-relocation bytes equal**, eight separately checked
  references. Unmodified, unlinked compiler output; **no raw identity claim**.

## Missing proof and provenance

The peer-row-encoders packet explicitly leaves this vector-writing map
unmatched. Its sizing sibling at 0x52014f0 is already compared. The earlier
vector candidate measures 902 bytes: after copying the four-byte address it
reloads the vector length and capacity. This packet preserves the append offset
captured before the copy through `set_len`. The complete 886-byte body now
matches outside relocations, including both growth paths and B-tree traversal.
Both variants have the same intended valid-input behavior; this is a compiler
comparison improvement, not evidence of a production wire bug.

The latest main, current registry/seed catalogue, prior worker branches and
packet READMEs were consulted. The originally considered three-block writer
0x5b3e0b0 was already recovered in newly fetched main and was abandoned before
implementation. Seed catalogue has no inferred-address seeds.

`model.rs` and `probe.rs` adapt the repository's MIT
`RE-005-node115-serialization-peer-row-encoders/harness/{lib,peers}.rs`.
The new replay and checks are independently authored MIT. Context functions
remain because codegen-unit grouping affects the B-tree traversal layout.
Seven codegen units and the generic reserve users are build devices, not a
claim about the original build. The `Word` encoder remains an explicit
call-interface stand-in; the packet does not execute it as a real wire codec.
No production crate, prior evidence or shared registry is changed.

## Static observations

`target.asm` is the full decoded FDE. `observations.json` binds the target body,
file offset, every local branch, all calls, four callee FDEs and one incoming
edge to their original bytes/hashes. All branch destinations are instruction
boundaries. Incoming call **0x5aaa87a** is decoded within the complete caller
FDE **0x5aaa810..0x5aaab63**; no whole-program xref census is claimed.

The encoder writes the map count through 0x5822910, then traverses BTreeMap
entries. Each entry writes u32 zero through 0x5821f30, four key bytes, one flag
byte, then its count through 0x5822910. Every fallible field stops on a result
other than discriminant 8. Both byte appends reserve through 0x5963a10 when
needed: four bytes if spare capacity is at most three, and one byte if length
equals capacity. The vector is at encoder+0x10; count and flag are at value+0
and +8. Original application names and complete native ownership remain unknown.

## Compiler and relocation analysis

Two fresh builds with rustc 1.95.0, edition 2021, optimization 3, overflow checks,
v0 mangling, ThinLTO and seven codegen units yield identical function sections
and relocation records. `compiled.hex` is the compiler's unmodified 886-byte
section. There is no assembly, byte transplantation, padding or truncation.

Only eight four-byte relocation operands are masked: five `R_X86_64_PLT32`,
two `R_X86_64_PC32`, and one `R_X86_64_GOTPCREL`. All **859/886 raw-equal**
bytes and **854/854 unmasked-equal** bytes are reported separately in
`comparison.json`. Every masked operand is also decoded and bound:

- Three scalar calls: 0x5822910, 0x5821f30, 0x5822910; source symbol roles checked.
- Two reserve calls: 0x5963a10; source reserve symbol checked.
- Constant at 0x459e6c: four zero bytes, matching the source constant in its
  defining post-ThinLTO object (it is undefined in the caller's object).
- Location at 0x64a3718: source and target path, length, line **534**, column
  **47** agree for `alloc/src/collections/btree/navigate.rs`. The target path
  pointer is resolved through its actual RELATIVE relocation to 0x43a956.
- Panic GOT slot 0x64df830: RELATIVE addend **0x1680c10**; source symbol is
  `core::option::unwrap_failed`. Its FDE digest is retained, not claimed equal.

References are measured from the target, not independently placed. Helper
body equivalence, final link placement, native allocator and unwind/LSDA
identity remain open. This one complete FDE does not establish component or
whole-node identity. Generic container attribution remains distinct from
first-party reconstruction credit.

## Reproduce and controls

From repository root, no arguments, offline:

```sh
python3 -B research/work-items/RE-005-i3929-serialization-rebuild-peer-map-writer/replay.py
```

Requires installed rustc 1.95.0, Python, Capstone, pyelftools and GNU binutils.
The replay builds sequentially under ignored `work/`; source paths are relative
within fresh build directories. `--record` explicitly regenerates evidence.
It reads the existing ELF/FDE/comparison helpers without modifying them.

- Both fresh builds, full FDE/CFG, incoming edge and all eight bindings pass.
- All **854** individual unmasked-byte corruptions and **8** altered reference
  operands are rejected below the whole-file digest guard.
- The original reload-after-copy form is rebuilt and rejected at **902/886**
  bytes; its hash and mismatch are preserved in `baseline.json`.
- Authored writer checks pass **911** fixtures in both debug and optimized
  builds: empty writes, retained prefixes, exact/short/spare capacities,
  repeated four-byte-key/one-byte-flag appends, and all byte values.
- Two safe Rust mutations (discarding the prefix and retaining the old length)
  are rejected by those fixtures. These test the writer, not the stand-in codec.
- No-argument replay also passes from a separately copied repository snapshot
  under `work/round9-4/relocated`, with fresh compiler outputs.
- `make doctor verify`, `make reproduce` and `git diff --check` pass. Exact
  output is retained in `offline.log`, `verification.log` and validation.json.
  Full suite and catalogue remain assigned to the coordinator.

Only authored Rust checks are executed; the target is parsed, never run.
Next: replace the scalar stand-in with a qualified primitive implementation
and resolve final placement and unwind metadata before claiming raw identity.
