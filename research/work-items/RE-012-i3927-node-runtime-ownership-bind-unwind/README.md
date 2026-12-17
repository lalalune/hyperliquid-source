# RE-012 #3927: bind-poll unwind extent and operation-drop ownership

Component: node-runtime. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Coordinates below are linked ELF VAs, with exclusive ends. New code is MIT.

This packet resolves the ownership of two previously unregistered 35-byte
operation cleanup helpers and localizes the five-byte difference between the
two unmatched bind polls. It does **not** close either poll's Rust comparison.
No gates or shared registries change.

## Scope and prior work

Initial checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`; final working
base: `8409173c6cb66551396240d752e8c47772b1df9b`.
Fetched and inspected newer main `8c8afa0b93dc9747fbf5c51559119e6772b4530f`
before committing: its changes do not touch the bind packets or this question.

Read the [bind packet](../RE-012-node115-listen-bind/README.md),
[retry packet](../RE-012-node115-listener-retry/README.md),
[delay packet](../RE-012-node115-listen-bind-delay/README.md) and
[port packet](../RE-012-consensus-listener-port-115/README.md).
The existing runtime registry retains both polls as extent-mismatch against
a 2,550-byte source; the target lengths are 2,727 and 2,722. The seed catalogue
has no inferred address seeds. No byte-window shard at inspection registered
either cleanup start below. Existing port/retry evidence establishes the
socket and timer context; it does not supply this pair's complete LSDA map
or this independent helper build.

## Observations

### Three-tag operation cleanup

| Poll / exact FDE | Cleanup call | Helper / exact FDE | Tail destination / exact FDE |
| --- | --- | --- | --- |
| A `0x2a64130..0x2a64bd7` | `0x2a64614` | `0x2ac88f0..0x2ac8913` | `0x2ab0780..0x2ab0851` |
| B `0x2b905a0..0x2b91042` | `0x2b90a79` | `0x2cab610..0x2cab633` | `0x2c96c90..0x2c96d61` |

The calls pass r13, whose bind-operation value is poll-frame +0xd0.
Both helper bodies test byte +0x88 == 3, byte +0x80 == 3 and **word**
+0x60 == 3, returning if any test fails. They tail-call with input +0x68.
Thus the poll-frame guards are +0x158, +0x150 and +0x130, and the payload
address is +0x138. The helpers have no LSDA. Their callers' LSDA rows send
an unwind from these cleanup calls to panic-in-cleanup pads at
`0x2a64bd1` and `0x2b9103c`.

Observation: these are shared-state-gated tail calls to the same local
payload drops used directly elsewhere in each poll. Inference, consistent
with the earlier bind trace: they are nested bind-operation cleanup.
The original Rust type names and tail helper implementations remain unproved
by this packet. A local caller census is complete for the two poll FDEs,
not for the whole ELF.

### Descriptor ownership across registration

Each poll has two calls to the ELF GLOB_DAT import `close`, slot
`0x64dfe78`: one on ordinary registration failure and one shared by two
exception landing pads.

| Operation | A call → LSDA landing | B call → LSDA landing |
| --- | --- | --- |
| Acquire runtime handle | `0x2a64990 → 0x2a64b38` | `0x2b90df2 → 0x2b90f9a` |
| Register descriptor, target `0x5cf2580` | `0x2a649b4 → 0x2a64b2f` | `0x2b90e16 → 0x2b90f91` |
| Ordinary error close | `0x2a649cf` | `0x2b90e31` |
| Shared unwind close | `0x2a64b3d` | `0x2b90f9f` |

The acquisition landing loads edi from ebp; the registration landing loads
edi from stack +0x78. Both then reach the same close call. This separates
ownership before and after the descriptor spill. A successful registration
branches around the ordinary close. The LSDA table contains 32 rows for A
and 31 for B; all 53/52 call instructions are recorded, including unresolved
register-indirect calls. An absent LSDA row is recorded as absent, **not**
as proof that the callee cannot unwind.

### Why A is five bytes longer than B

| Changed unwind region | A bytes | B bytes |
| --- | ---: | ---: |
| `0x2a6455d..0x2a64681` versus `0x2b909cd..0x2b90ae3` | 292 | 278 |
| `0x2a64bb4..0x2a64bb9` versus `0x2b91016..0x2b91024` | 5 | 14 |
| Net A minus B | **5** | |

Outside these two regions, all 478 remaining instruction shapes and widths agree.
This diagnostic ignores direct control-flow destinations and RIP-relative
displacements; it supplies **no byte identity credit** and does not prove
target/data identity. Complete original call bindings and direct branches
are retained in [records.json](records.json).

The central differences include unwind epilogue sharing and a capacity
predicate: A explicitly excludes `0x8000000000000000` and zero before
releasing the retained allocation; B uses signed `> 0`. Those predicates
agree for zero, positive signed capacities and the sentinel, but not for
other negative bit patterns. Their equivalence requires a capacity invariant
not proved here. The last region duplicates the +0xc9/+0xca poison-state
store in B. The extent difference must not be treated as padding.

## Independent implementation and comparison

[operation_drop.rs](operation_drop.rs) implements only the observed three
guards and pointer adjustment; `release_error` is an unresolved external
declaration, not a fabricated destructor. It uses opaque storage and an
unaligned u16 load. No node, compiled object, socket or service is executed.

Build options: `--edition=2024 --crate-type=lib --emit=obj -C opt-level=3
-C panic=abort -C relocation-model=static`.
Two independent rustc invocations produce identical objects. Both target
helpers are 35-byte complete FDEs; the Rust symbol is a complete 35-byte
STT_FUNC. Each comparison has 31 raw-equal bytes. The one compiler
R_X86_64_PLT32 relocation occupies offsets 30..34, addend -4, and references
the declared external helper. All 31 bytes outside that field agree, and the
target operand is checked against the respective error-drop FDE start.
No target bytes are transplanted or source bytes patched.

The first position-independent diagnostic emitted 36 bytes with a GOTPCREL
jump and was rejected for unequal extent. The explicitly static relocation
model gives the direct tail transfer. This does not recover the node's build
flags or prove its original ABI, panic strategy, or compiler graph. No Cargo
dependencies are needed for this bounded rustc-only comparison.

## Replay and controls

From the assigned repository root, with Python 3.12.3, Capstone 5.0.7,
pyelftools and rustc 1.95.0 (59807616e 2026-04-14):

```sh
p=research/work-items/RE-012-i3927-node-runtime-ownership-bind-unwind
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make doctor verify >work/worker11/doctor-verify-final.log 2>&1
make reproduce >work/worker11/reproduce.log 2>&1
```

The replay checks the full input digest, actual FDEs, full instruction decode,
direct-branch boundaries, LSDA encodings and row/landing boundaries, call
relocations, selected resource-ownership facts, helper bodies, compiler
relocation and saved evidence. `--write` regenerates only this packet's
records. Objects go under ignored work/. The compiler runs sequentially.

Controls: all 35 byte flips in each target helper are rejected, including
each relocation byte; shortened and shifted windows are rejected (74 total).
Six landing-pad and four close-slot redirections are rejected by the explicit
ownership assertions. Six real LSDA header/table encoding or truncation
mutations are rejected by the parser after authenticating the original ELF.
These controls operate on analysis inputs, never executed machine code.

## Results and remaining gaps

[validation.txt](validation.txt) contains the focused replay output and
verification summary. [raw.txt](raw.txt) retains compact original disassembly,
the initial unequal-extent diagnostic and the compiler relocation output.
[records.json](records.json) carries input/body/object/source hashes and the
complete two-poll local edge evidence.

No full poll Rust identity, whole-node coverage, complete indirect-call
resolution, original type identity, tail-helper source closure, runtime
behavior or current-network compatibility is claimed. Jump-table dispatch
edges and exception action/type semantics beyond the observed action indices
are not fully reconstructed here. Next: recover the compiler/source conditions
for the two different unwind capacity predicates and epilogue sharing while
preserving the now-explicit operation and descriptor ownership boundaries.
