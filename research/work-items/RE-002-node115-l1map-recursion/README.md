# RE-002 · Recursive B-tree insertion behind L1Map

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [entry comparison](../RE-001-node115-l1map-pairs/README.md)
identified 67 BTreeMap insert_entry specializations. Where do they
split and insert into the tree, and which cleanup calls can be bound
without trying addresses against the recursive function itself?

## Direct evidence

Every one of the 67 complete tree entry functions has an E8 call at
the offset of its Rust `insert_recursing` relocation. The decoded
calls lead to 60 distinct .text FDEs. Thirty-eight already had source
comparisons at `6919e9454`. They serve as disjoint witnesses below.
Six more FDEs lack a matching definition from the parent build.

The remaining 16 complete functions contribute 66,332 **dependency**
bytes. The main archive leaves nine unresolved PLT32 fields in their
original compiler form. Each has two possible targets.

| Group | FDEs | Bytes | Equal before | Equal after | Mask bytes after |
| --- | ---: | ---: | ---: | ---: | ---: |
| All references predicted | 7 | 28,676 | 27,185 | 28,676 | 0 |
| Two choices for tuple cleanup | 9 | 37,656 | 35,604 | 37,620 | 36 |
| Total | 16 | 66,332 | 62,789 | 66,296 | 36 |

The seven complete placements start at `0x1c8f020`, `0x1c95ee0`,
`0x1c9db10`, `0x34cd200`, `0x34f4de0`, `0x4c46de0` and `0x4c8a190`.
The 38 existing witnesses receive no new credit. All 16 new rows belong
to Rust alloc. This comparison advances the shared call graph only.

## Placement and controls

[rebuild.py](rebuild.py) repeats the parent Rust 1.95.0 build and checks
its four compiler archives, comparison and target identity. Each direct
call selects a complete compiler definition by symbol, retaining every
caller. The parent already checked the entry bodies against #115 with
their own relocation masks. These masks supply no bytes for placement.

1. The witnesses identify ten common GOT or PLT destinations, including
   the allocator, memory copy, panic and unwind calls. Check import slots
   for memcpy, memmove and _Unwind_Resume and check relative relocation
   destinations against the FDE set for the internal calls. Each of the
   three separate entry clusters also determines twelve literal or panic
   Location placements. Check the actual literal contents or the
   relocated file path, length, line and column from the Rust object.
   The witnesses must agree on every shared binding.
2. Fourteen of the recursive functions have a 20-byte key carrier and
   a value requiring cleanup. The entry function references two copies
   of the same Rust value destructor. Use the one nearer the recursive
   target, requiring the other to be nearer the entry. In the example
   at `0x26d9990`, the call at `0x26d99e9` reaches `0x1ca0b30`.
   The two value cleanup references point to `0x1c56670` and
   `0x26ac530`. Six calls in the recursive function use the former.
3. The tuple places its eight-byte-aligned value at +24. Search for
   complete cleanup FDEs within 65,536 bytes of the value cleanup and
   within eight bytes of its length. Exclude all recursion targets.
   Compare decoded instructions with the four RDI-relative field
   displacements advanced by 24, ignoring NOPs and encoding local
   branches by instruction index. Require the same register operands,
   immediates, external calls and RIP-relative targets. This structural
   test locates a cleanup destination. It awards no code credit to the
   destructor and does not establish an application type.
4. Five searches give one candidate. The other nine give two, e.g.
   `0x1c57060` and `0x1c57d30` for the example above. The two remaining
   functions have no tuple drop. Encode each fixed four-byte operand
   from its compiler relocation as `destination - 4 - field_va`.
   All 877 bindings are tested by toggling bit 3 of the operand. Also
   reject an opcode change and a one-byte shift per function.
5. Compare the unwind programs, extent and CIE personality bindings
   with the same rules as the parent. Fourteen compiler exception
   tables of 132 bytes and two of 60 bytes agree exactly. The source
   and target frame records are retained, including the separate CIE
   backpointers, initial locations and exception-table references.

The seven rejected definitions include six length mismatches and
24 unmasked byte differences at `0x4c42ed0`. Two callers of
`0x34bc6e0` suggest different compiler definitions. One mismatches
in length and the other qualifies as an existing witness. All seven
failures remain in [the comparison](comparison.json) along with the
complete set of incoming calls. Uniqueness is conditional on these
layouts, proximity bounds and witnesses. Original crate boundaries,
application types and the full cleanup implementations remain open.

## Offline replay

With the same locked allocator, Rust toolchain and Python Capstone
dependency as the entry comparison, run from the repository root.

```sh
p=research/work-items/RE-002-node115-l1map-recursion
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" work/l1-pairs/replay
python3 -B -m pytest -q tests/test_first_party_byte_census_115.py
```

The [offline output](replay.txt) checks `unlinked.bin` from the compiler
and `placed.bin` with only the independent bindings. For the nine
two-choice functions exactly one trial per function also matches after
the final reference is set. These 37,656 bytes remain separate in
`finite-code.bin` and are excluded from raw credit. Replay allows the
same bijection of Rust symbol hashes and local FDE backpointer changes
as the parent while requiring identical code archives. No captured node
code was executed. No component acceptance gate changes.
