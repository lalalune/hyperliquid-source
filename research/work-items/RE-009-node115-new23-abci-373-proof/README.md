# RE-009 #3923 · Locus hcm visitor

Component `abci`, worker new23-abci-373. Linux x86-64 #115 only,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested tree based on `989d665b6bf56d0d1cff0bdaa12b744fb720b766`.

## Evidence

Change types: non-ui

Proof of change: candidate for the existing `node115-fp-elf-root-enum-44ebe70`
window in fp-abci. The RE-002 enum packet matched generic plain3 after
relocation qualification. RE-009 wave2 placed the unwind edge. Its registered
slice still differs at 28 positions. This independent Rust visitor uses the
actual scalar crate's HcmMode and resolves the remaining seven fields from a
different enum. No new coverage range or registry edit.

| Comparison against 0x44ebe70..0x44ebfb4 | Equal bytes / 324 |
| --- | ---: |
| Fresh object before placement | 292 |
| Registered wave2 source | 296 |
| Fixed bytes plus independently evaluated ELF fields | 324 |

Observed ELF VAs and raw output are in offline.log. Two dynamic relocation
pairs reference the visitor alongside 0x44ebfc0. FDE 0x12a8ae4 agrees with
the unwind header and index. Capstone decodes through the resume call,
including both returns and cleanup jumps. All local jump targets start
instructions. The three arms stage 1, 0 and 2 respectively at RSP. Overflow
on zero minus the destination word returns 1. A zero slot count returns 2.
Otherwise the first slot is tested against 0x8000000000000001. Equality
takes the initialization path. Both paths converge on the qword writer.

Placement hypothesis from the [five-way peer](../RE-009-node115-root-enum-five-way/README.md)
at 0x44e6df0 is that the two visitors share their concrete helper bindings.
All five call pairs agree. The first call uses GOT 0x64df560 resolving to
0x14196d0, the second reaches registered drop 0x41c70d0 directly. The
shared final indirect call uses 0x64df538 resolving to 0x14199b0. The PLT
ordinal independently checks _Unwind_Resume. Helper FDEs and registered
digests are checked. The verifier maps symbols from the new object's RELA
entries to these destinations before reading the held-out visitor body.
It compares each signed little-endian field as destination + addend minus
field VA (types 9 GOTPCREL and 4 PLT32), and all remaining bytes directly.
No masks, rewritten object, or target-derived instruction operands.
The alternate GOT 0x64df4d8 reaches the same writer but fails at +0x115.
A corrupt input buffer with inverted JE fails at +0xa.

## Rust and limits

The [scalar packet](../RE-009-i11359-locus-scalar-root/README.md) supplies
the compact +0xb99 and child 13.0 interpretation. lib.rs uses
node115-chain-name-codec for chain validation and node115-abci for row
types and hashing. tests/scalars.rs covers all tag combinations, one-field
changes, defaults, malformed tags, size boundaries and independent vectors.
visitor.rs adds a test connecting from_compact, the visitor's emitted word
and root_rows for each valid mode. It exercises wrong node kind, missing
slot, first initialization, reuse and an untouched extra slot.

The [RE-002 root model](../RE-002-node115-elf-root-enums/root.rs) supplies
the slot type and opaque u64 calls. Test hooks count allocations requested
and record words. The helper implementations, LSDA contents, caller identity
across all uses, full Locus root and checkpoint handoff remain outside this
comparison. This is one FDE with predicted placement, no linked node,
captured execution, production source edit or acceptance change.

## Reproduce

Test results: make doctor passed. make verify stopped at an unrelated
packet digest mismatch for src/node115-frame-stream/src/lib.rs on this
base. Earlier checkout f9da05f51b stopped at src/node115-agent-erase-state/nonce.rs.
Isolated checks passed twice with identical stdout. From repository root
with work/ present, Python 3, Capstone 5.0.7 and pyelftools 0.32, run

```sh
p=research/work-items/RE-009-node115-new23-abci-373-proof
python3 -B "$p/verify.py" >work/replay373 && cmp "$p/offline.log" work/replay373
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier runs `cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-locus-scalar-root/Cargo.toml`
with a temporary target directory in work/, then rustc +1.95.0 with
edition 2024, opt-level 3, overflow checks, v0 mangling and one codegen
unit for the model, test and two object builds. Cargo progress goes to
stderr. The six crate tests and one visitor test passed. The full object
hash, visitor hex, ELF relocation symbols and disassembly excerpts are in
the log. Integration review owns PR accounting and the full suite.
