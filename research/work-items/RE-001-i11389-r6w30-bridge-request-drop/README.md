# RE-001 #11389 #3929: bridge tagged cleanup at 0x44e1bb0

Component: bridge. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/base revision is pinned in `inputs.json`. New independent MIT Rust is
`drop.rs`; no imported source, old packet edits, registry changes or gate claims.

## Bounded question and new result

Can the complete cleanup function called at `0x44d71a4` and `0x44d782b`
be reconstructed, including its eight-way dispatch table? This is separate
from the earlier worker's Expected-vtable and owned-error constructors.
The base's active registry has no window intersecting this FDE (`overlap.json`).
This does not claim absence of other workers' unintegrated work.

The independently authored adapter builds to 63 bytes: **47/63 raw-equal**
before relocation, **63/63 equal after four explicit ELF relocations**.
The complete 32-byte table also matches after its eight compiler relocations.
An initial external/public nested-call boundary produced a 65-byte candidate
with indirect jumps and was not accepted; a private Rust boundary gives the
observed direct jumps. No claim is made for that boundary shim.
No bytes are patched into source or transplanted into an implementation.
`results.json` retains raw source, target and placed bytes, all relocation
records, and every corruption-control name. No byte is masked after placement.

## Observations

All addresses are ELF VAs. Actual `.eh_frame` FDE is
`[0x44e1bb0,0x44e1bef)`. Table at `0x7d0098` has eight signed PC-relative
entries. Complete target disassembly is in `target.asm`.

| Tag | Observed cleanup |
| --- | --- |
| 0, 1, 2, 3, 5 | Return without reading the payload |
| 4 | Tail-call `0x3934540` with storage pointer +8 |
| 6 | Tail-call the same helper with storage pointer +16 |
| 7 | Read capacity at +16; return if zero; otherwise load pointer at +24 and tail-call through GOT `0x64df4a0` with size capacity times 32 and flags zero |

The table's destination offsets within the body are
`[19,19,19,19,45,19,54,20]`. The multiplication is an unchecked shift in
the target. Valid allocation capacities are the adapter's precondition.
There is no tag bounds check; tags outside 0..7 are outside its domain.
Replay never invokes the unsafe adapter with such a tag.

The two callers have FDEs `[0x44d69f0,0x44d7210)` and
`[0x44d7210,0x44d7860)`. Replay validates their full-body hashes, disassembles
from the FDE starts to establish call instruction boundaries, and checks both
direct call destinations. Existing bridge handler attribution is quoted as
focused context in `ownership.txt`. Both calls occur on cleanup paths; no
signing or handler execution is performed. The layout is consistent with an
eight-variant bridge request; the original private enum identity is **inferred**.

The native adapter uses an opaque, private, non-inlined nested-call boundary.
That shim is not a reconstruction of `0x3934540`; only the adapter is compared.
The `_rjem_sdallocx` boundary name follows the existing allocator convention.
Replay validates the actual target RELATIVE GOT relocation and helper FDE
membership; it does not prove allocator or nested-helper equivalence.

## Replay and controls

From repository root, no arguments:

```sh
python3 -B research/work-items/RE-001-i11389-r6w30-bridge-request-drop/replay.py
```

Requirements: Python with pyelftools and Capstone, installed Rust 1.95.0, and
only the authenticated target at `artifacts/node/115/hl-node`. No Cargo graph,
network, historical Git objects, shared source tree, cache or prior packets
are needed. The script finds root relative to its own file and builds inside
a temporary directory in this packet, removed on exit. `versions.txt` records
tools. Compiler flags: edition 2021, opt-level 3, overflow checks enabled,
crate name `bridge_cleanup`, library object emission; default unwind strategy.
Only freshly authored callback tests run, never the captured target.

The replay checks both complete extents, exactly four code relocations and
eight table relocations, and the entire placed code/table. It rejects **130
controls**: one-bit changes at every body/table byte, truncated/extended
extents, every omitted or shifted relocation, wrong bindings, wrong FDE bounds,
and missing/wrong allocator GOT bindings.

The authored Rust executable tests **96 cases**: all eight tags, capacities
0, 1, 2, 255, 4096 and `isize::MAX/32`, with length zero or capacity. It checks
callback count, pointer adjustment, size, flags and unchanged input storage.
Callbacks merely record arguments; synthetic allocation addresses are never
dereferenced or freed. These are boundary tests of reconstructed dispatch,
not captured-node differential execution or allocator validation.

## Validation and limits

`doctor-verify.log`, `focused-tests.log`, `reproduce.log` and
`checks-status.txt` record passing `make doctor verify`, all 67 tests in
`python3 -B -m unittest tests/test_alt_state_decoders_115.py`, and
`make reproduce`. `isolation.log` records replay
from two different absolute roots, each containing only a copy of this packet
and the authenticated target. Replay output must equal saved `results.json`.
`final-verify.log` records the successful staged-packet `make verify` run
(10,685 manifests verified). `git diff --cached --check` passed.
`MANIFEST.sha256` pins every durable packet file other than itself.

No function-coverage denominator or completion gate changes. Original enum
types, nested cleanup closure, allocator semantics, whole caller equivalence,
exception metadata equivalence and whole-ELF identity remain unresolved.
Next: recover the nested cleanup at `0x3934540` against its real layout and
call graph; matching the adapter does not establish that helper's semantics.
