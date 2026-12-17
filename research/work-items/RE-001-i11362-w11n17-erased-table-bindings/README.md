# RE-001 / #11362 / #3929: close two Nibbles formatter table bindings

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker 17; coordinator snapshot in `provenance.json`. All addresses are linked
ELF VAs, ends exclusive. New code is independently authored MIT Rust/Python.
Only this new packet changes. No captured code was executed or emulated;
no networking, wire action parsing, cryptographic work or shared changes.

## New gap and result

**`0x5bd6b90..0x5bd6ccf` and `0x5bd6cd0..0x5bd6e12` are the one-reference
and two-reference Nibbles debug formatter implementations selected by the
following concrete diagnostic dispatch tables.** Both FDEs remain unknown in
the owner ledger and have no overlapping window in the current registry.
The prior ledger alone is insufficient: supporting forwarding thunks already
have newer exact-copy registrations. Those are explicitly prior work below.

| Outer table, method at +24 | Forwarding thunk | Debug table supplied | Debug table +24 FDE |
| --- | --- | --- | --- |
| `0x64bdef0`, `0x64beac8` | `0x5bd4a90..0x5bd4aa7` | `0x64be750` | `0x5bd6b90..0x5bd6ccf` |
| `0x64beb20` | `0x5bd4b30..0x5bd4b47` | `0x64be7f0` | `0x5bd6cd0..0x5bd6e12` |

These are five closed table-to-FDE edges, not a survey or a runtime
call-target census. Each table contains `0,8,8,method`; method file bytes are
zero, with their value supplied by `R_X86_64_RELATIVE`. `observations.json`
retains all raw words, addends, full FDE/CIE records, body hashes and every
instruction of the four selected functions. FDEs come from actual `.eh_frame`
records, not next-start estimates or catalogue labels.

The newly bound implementations are core reference-Debug forwarding with
inlined **nybbles::Nibbles formatting**. This supports a dependency-level
semantic owner, distinct from alloy-trie code that constructs the outer tables.
The exact original mangled symbols and instantiated generic spelling are not
recovered; source/version identity is not inferred from callers alone.

## Target-grounded formatter identity

The 319-byte FDE starts `mov r11,[rdi]`; the 322-byte FDE starts
`mov rax,[rdi]; mov r11,[rax]`. Both then unpack the formatter's writer pair
from RSI and read the length qword at `[r11]`. This proves the different
pointer depths independently of any assumed Rust type name.

For zero length, each tail-calls writer slot `+0x18` with the same literal
at `0x940da0`, exactly eleven bytes `Nibbles(0x)`. For nonzero length, each
loads four limbs at Nibbles offsets `+8,+16,+24,+32`, computes `256-4*length`,
and uses the same SHRD/SHLD/SHR/SHL and conditional-move sequence. The boundary
at length 33 selects the two-limb half-shift cases. The four resulting limbs
are placed on the stack; a formatting argument names `0x5bd39f0`, carries the
length as a 16-bit width, and uses format data `0x940dab` through the relocated
formatting helper slot `0x64df6f0`. Every RIP reference/addend is retained.
All direct internal branch destinations are instruction boundaries.

The licensed local `nybbles-0.4.9/src/nibbles.rs` supplies a matching
`#[repr(C)]` layout: usize length then U256, with at most 64 nibbles. Its
Debug implementation has the same empty text and, otherwise, formats the
value shifted right by `(64-length)*4` as hexadecimal padded to `length`.
This joint layout, literal, pointer-depth, width and arithmetic evidence
supports the Nibbles formatter identity. The local source is a reference;
this packet does not assert the target uses exactly version 0.4.9.

The full formatter bodies and their helper/data edges are observed, not
independently rebuilt here. No valid behavior is claimed for lengths above
64. The integer-format helper, writer implementations, formatting language
encoding and unwind/dependency closure remain outside this packet.

## Producer and forwarding closure

RIP-relative LEA candidates are verified by decoding from their actual
containing FDE starts. The scan covers this reference encoding throughout
`.text`; it is not proof of absence of other encodings or computed producers.

* `0x5bc6930` and `0x5bc6d00` construct `0x64bdef0`; `0x5bd5680` constructs
  the duplicate-method table `0x64beac8` at `0x5bd5885`.
* `0x5bd5b50` constructs `0x64beb20` at `0x5bd6087`, and `0x5bd63a0`
  constructs the same table at `0x5bd688f`. Instruction windows retain the
  neighboring stack stores rather than just citing table addresses.
* The latter producers reference the branch-child and extension-child trace
  messages and source locations `alloy-trie/src/proof/retainer.rs:284:17`
  and `:220:17`. The full paths are embedded artifact data, not local paths
  accessed by replay. Local licensed alloy-trie 0.9.9 source has matching
  diagnostic events with `?path` and `?short_key`; line numbers differ.
* The two complete six-instruction thunks receive value/field/visitor-data/
  visitor-table in RDI/RSI/RDX/RCX. They load the visitor callback from `+0x60`,
  replace RCX with the specific debug table, and tail-call with
  `(visitor-data,field,value,debug-table)`. No value bytes are dereferenced.

The local licensed tracing-core 0.1.36 `field.rs` has `DebugValue<T>::record`
forwarding to `Visit::record_debug`; its std, non-valuable visitor method order
is consistent with slot `+0x60`. This supports the recording-role attribution,
not the exact original generic symbol. Runtime visitor-table identities are
unresolved. The two selected debug tables and their formatter entries are
closed even though the caller-supplied visitor callback remains dynamic.

## Independent Rust comparison and controls

`thunks.rs` reconstructs the complete forwarding contract and descriptor
layouts; `format_nibbles` and `format_nested` are explicit external boundaries,
not invented formatter implementations. This supporting comparison is **not
new function-coverage credit**: both thunks are already in
`exact-copies-differing-callees.json`, attributed there to the same generic
body with differing referents and “Concrete type not established”. The new
contribution follows those referents through concrete tables to the two
previously uncovered formatter FDEs and resolves their layout/formatting role.

Two builds with rustc 1.95.0, edition 2021, `--crate-type lib --emit=obj
-C opt-level=3 -C panic=abort` must produce identical objects. Each complete
STT_FUNC is 23 bytes, with one compiler-emitted PC32 relocation at offset 10,
addend -4, to its own descriptor. Each descriptor has one absolute relocation
at offset 24 to its declared formatter. Resolving those real relocations with
the independently observed bindings yields exact complete body equality and
the matching table header/method. Unrelocated bodies are not raw-equal. No
operand mask, opcode patch, padding, truncation or target-byte transplantation
is used. Raw and resolved body hex, symbol bindings and compiler identity are
retained. This is not a linked-library or whole-node equivalence claim.

The earlier global-descriptor candidate emitted MOV/GOTPCREL
(`48 8b 0d 00 00 00 00`), differing from target LEA/PC32
(`48 8d 0d b2 9c 8e 00`). Local descriptor linkage produced LEA without opcode
patching. An initial selection of adjacent bool/list thunks was abandoned
when the current shard check found their prior comparisons; it receives no
new claim. A temporary Rust test-list syntax error was fixed before the
successful recorded runs; no failed comparison was accepted.

Offline Rust tests exercise 200 forwarding cases across zero, alignment,
signed-width and maximum-word boundaries, checking unchanged value/field,
correct descriptor and exactly one callback. They execute only our Rust.
434 negative controls reject every resolved-body bit flip, every truncation,
appended bytes, wrong descriptor binding and table-header/method substitutions.
44 checks reject thunk interior addresses as FDE starts. For the new formatter
bodies, 649 hash/extent controls reject changed bytes and altered extents;
all interior addresses remain inside the correct FDE, and all direct branches
land on decoded instructions. These are static evidence/comparator controls,
not target runtime tests or malformed-input safety claims.

## Reproduce and limits

From repository root (Python, Capstone, pyelftools, installed Rust 1.95):

```sh
python3 -B research/work-items/RE-001-i11362-w11n17-erased-table-bindings/replay.py
(cd research/work-items/RE-001-i11362-w11n17-erased-table-bindings && sha256sum -c MANIFEST.sha256)
```

Default replay has no required arguments, checks the target digest, reparses
FDEs/relocations, rebuilds and tests our code, and compares saved observations.
Temporary build files remain inside this packet and are removed automatically.
`--record` is an explicit authoring mode. Dependencies and licensed references
are pinned by hash. `raw.txt` is independent GNU binutils 2.42 disassembly/FDE
output (trailing display whitespace removed). Provenance includes coordinator revision, ledger rows, actual overlap
checks, prior supporting windows and seed-file hash.

`checks.log` records successful `make -j2 doctor verify`; `reproduce.log`
records `make -j2 reproduce`; `replay.log` records the focused replay. Manifest
and diff checks are performed before commit. Doctor reports Ghidra and Rust
1.94.1 unavailable; neither is required. No full-suite, hosted-CI, captured
runtime, shared registry or milestone claim is made. No existing evidence is
altered and no numerical completion credit is requested.

Remaining: reconstruct and compare the two formatter bodies and their integer
format helper, then identify concrete visitor-table producers if runtime
call-target closure is needed. Full #11362/#3929 acceptance remains open.
