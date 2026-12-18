# RE-011 / #3922: Slice C nested archive-read cleanup

Component `evm-rpc`. Sole target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1afde9430f5f86cc4e9a65e4037c18782afec13d`. Agent
`bx_f8vypmgd_agent-2`. All four new windows are inside Slice C.

## Question and result

Which nested reads must be cleaned up on unwinding from the block-hash and
transaction-hash handlers? Four previously unregistered full FDEs now have
independently authored Rust object comparisons: **148 B, 135 raw-equal B,
132/132 bytes equal outside four PLT32 relocation fields, zero non-relocation
differences**. These are four relocation-qualified bodies, zero raw-equal
bodies. This does not close the component denominator or identity gate.

The existing owned inventory listed these addresses as functions whose only
referrers were evm-rpc. The complete active registry (inline rows and every
listed shard) had no window intersecting them. The batch-5 packet covers the
outer handler destructors, not these four intermediate cleanup functions.
The archive-joins packet covers their common child destructor separately.
No older evidence, imported sources, or submodule pins are changed.

## Observations

Coordinates are ELF virtual addresses; ends are exclusive. The verifier parses
actual `.eh_frame` records, checks complete compiler symbol/section extents,
and completely decodes each target body. `records.json` preserves FDE/CIE
identities, raw differences, object relocations, caller instruction bytes and
helper identity. `target.asm` and `source.asm` preserve both disassemblies.

| Target FDE | State bytes, in checked order | Child | Observed caller(s) |
| --- | --- | --- | --- |
| `0x29e6c60..0x29e6c85` | +0x160, +0x14a, +0x131 | +0x60 | `0x2a23350` |
| `0x29e6db0..0x29e6dd5` | +0x170, +0x139, +0x121 | +0x50 | `0x2a267a0` |
| `0x29e7470..0x29e7495` | +0x160, +0x149, +0x131 | +0x60 | `0x2a28c80` |
| `0x29e7640..0x29e7665` | +0x178, +0x139, +0x121 | +0x50 | `0x2a28300`, `0x2a29760` |

Each function returns immediately at the first state byte other than 3. Only
three consecutive 3 values tail-call `0x29e6c90`, with the indicated child
pointer. They do not update any frame bytes. Their five callers contain
unwind cleanup sequences that then release the store and resume unwinding.
The caller edges are rechecked directly; the method names come from the
existing [request/handler join](../RE-011-node115-whole-evm-rpc-proof/README.md):
block by hash, transaction by hash, count by hash, system transactions by hash,
and transaction by block hash/index. State 3 as suspension and the helper as
archive point-future drop follow the independently documented
[archive read](../RE-009-node115-archive-joins/README.md) and
[outer cleanup](../RE-011-node115-evm-rpc-identity-batch-5/README.md) contracts.
The raw three-byte predicates do not depend on these inferred names.

## Implementation and relocation boundary

`harness/src/lib.rs` is an MIT unsafe Rust projection of the observed frame
layout and short-circuit checks. The production library has an **undefined
external Rust-ABI declaration** `drop_archive_point`; no fake or alternate
callee implementation enters the compiler object. Its one-to-one binding is
`drop_archive_point -> 0x29e6c90..0x29e6d7b`, with the full target FDE digest
recorded. There are no referenced literals, jump tables or vtables in these
four bodies, and no relocation relaxation is used.

The source object is compiled with rustc 1.95.0, edition 2021, opt-level 3,
overflow checks, one codegen unit, and relocation-model static. This last flag
selects a direct PLT32 branch for the declared external boundary. The default
PIC probe produced 38-byte bodies with a GOT-indirect branch; that exploratory
mismatch received no credit. These are reproducible fragment flags, not a
claim to have recovered the whole node's compiler/linker flags. No source body
is patched, rebased, linked to a target address, or copied from the target.

The helper's implementation, ABI type beyond the pointer interface, unwind
metadata equivalence and transitive dependencies remain outside this match.
The external declaration prevents linking an integrated executable until the
real helper is supplied. The test-only observer records dispatch and supplies
no helper implementation evidence. In particular, this packet does not assert
that masked call operands alone prove callee identity.

## Reproduce and controls

From the repository root:

```sh
p=research/work-items/RE-011-i3922-slicec-nested-read-cleanup
python3 "$p/verify.py" --rebuild
CARGO_TARGET_DIR="$PWD/work/agent2-slicec/cargo" cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python requires Capstone and pyelftools; versions and exact compiler flags are
in `records.json`. Temporary objects and variants remain under ignored `work/`.
The default verifier checks saved evidence without rebuilding; `--rebuild`
compiles twice into separate directories and requires byte-for-byte identical
complete source bodies and relocation symbols. `--write --rebuild` explicitly
refreshes compiler evidence. No captured code or network service is executed.

The verifier rejects 148 corruptions: every non-relocation byte flip plus a
wrong target callee hidden inside the mask, a wrong source symbol, an omitted
relocation and truncation for each body. Three separately compiled variants
change the suspended tag, inner state offset, or child pointer offset; all
12 variant bodies fail. The Rust test checks 3,572 dispatch cases: every u8
value in each state position with other states suspended, and the 0..4 state
Cartesian product. It checks the exact child pointer, one-or-zero calls and
absence of frame writes. These test the established wrapper projection, not
execution of the original destructor or synchronized-state API behavior.

## Evidence and limits

Change types: non-ui

Test results: `offline.log` contains the exact replay and locked offline Rust
test output. Repository validation is retained in `validation.log`.

Proof of change: four newly compiled full FDEs, with original xrefs, extents,
unmodified object bytes, one-to-one symbol binding and negative controls.

Runtime logs: offline authored-code tests and static comparison only; target
execution, live requests and chain actions are not used.

No gate is changed. The evm-rpc ownership census still includes unresolved
classes and is not a closed full-scope denominator. `/evm` and `/health` on
synchronized state (#11361) remain unaccepted; these cleanup findings constrain
failure paths but do not validate the current HTTP server or its state source.
Next: reconstruct the remaining block/receipt request polls with their actual
helper and data bindings, and connect them to authenticated state before
crediting integrated API behavior.
