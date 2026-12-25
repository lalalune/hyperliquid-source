# RE-002 #3929 · phf_macros and the revm opcode namespace

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component vendored-crates, local23-phf-macros. Assigned baseline
`222005b74705fb0168d685e548a49d5494a5edfb`. Observed checkout
`09bf261800fdc7f994a4165cc7a2968f48cd5aab`. Git diff across those revisions
showed no changes to the inputs under src/node115-db used here.
The source bundle digest in offline.log hashes the concatenated binary
SHA-256 digests in verify.py input order.

## Question and source

Can the opcode tables support attribution of the optional name parser to
phf_macros? The vendor inventory records unversioned revm-bytecode paths.
RE-011-node115-opcode-tables already maps the numeric slots and
RE-011-stack-control-flow-115 describes the first pair of PUSH tables.
This check compares the two representations of the same source domain
and tests the PUSH width binding across all five caller copies.

Under src/node115-db/vendor, phf_macros-0.13.1/Cargo.toml declares an MIT
host proc macro. The adjacent node115-db Cargo.lock lacks phf_macros.
In revm-bytecode-41.0.0, the default parse feature selects optional phf
with macros. phf-0.13.1 reexports phf_macros::phf_map. In src/opcode.rs
the opcodes! declaration feeds both numeric constants and the parse-gated
NAME_TO_OPCODE. The paste callback emits literal names paired with OpCode
values. src/opcode/parse.rs calls get(s).copied().

phf_macros src/lib.rs build_map emits key/value pairs in state.map order.
phf_generator-0.13.1 src/lib.rs assigns source indices to distinct slots.
phf src/map.rs get_entry compares the borrowed stored key to the query.
Thus an intact map of these &'static str keys requires all spellings,
independent of permutation, tuple layout, hashing parameters or pooling.

## Evidence

Only 14 of 154 names occur even as substrings in .rodata. All 32 PUSH1
through PUSH32 literals occur in the source control and zero occur anywhere
in the entire ELF. This excludes an intact file-backed literal map of this
form, assuming ordinary contiguous Rust string storage.

In contrast, the five ELF virtual addresses in offline.log load table
addresses via RIP-relative LEA into RSI, stack destinations into RDI and
0x800 into EDX. Each indirect call resolves through GLOB_DAT 0x64df508
to memcpy. The verifier reads 256 R_X86_64_RELATIVE addends per source.
Using the undefined 0x0c slot as the default, all five non-default domains
equal the 154 source indices. This comparison alone cannot detect a swap.

For each of 160 PUSH slots the verifier checks the stack bound compare,
short JA and cursor load, then uses the branch destination plus the
three-byte overflow return as the slice end. It checks INC or ADD by the
source immediate_size before the store to [rdi+0x118], success return and
overflow return. All three placements per width agree byte for byte,
3,115 bytes per ordered set without masks. These are local instruction
checks and raw comparisons across placements, without an FDE or full
semantics claim. Swapping the last table's PUSH31 and PUSH32 addends in
memory preserves the domain but fails the PUSH31 check at 0x50b5660.

## Replay and limits

From the repository root, tested offline on macOS arm64 with Python 3.12.14
and pyelftools 0.33 using little-endian ELF64 RELA records.

```sh
p=research/work-items/RE-002-node115-local23-phf-macros-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Numeric dispatch is consistent with the vendored opcode definitions.
No target macro version, feature selection or build ownership follows.
Dead stripping, specialization or a disabled parser could all explain
the missing map. Resolving host use requires separate build evidence
such as a digest-linked compiler invocation showing the macro dependency.
No target execution, build, catalogue credit or gate change.
