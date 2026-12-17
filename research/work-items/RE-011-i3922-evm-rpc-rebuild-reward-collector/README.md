# RE-011 #3922: complete reward collector compiler comparison

Component: evm-rpc. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`.
New independent MIT Rust candidate and static comparison; **unmatched**.
No gate, registry or existing source edits. No target execution or emulation.

## New result and overlap

The existing reward crate implements a typed, zero-start, fallible API. The
construction, reward-source and reward-emulation packets already establish the
arithmetic and selected caller; those observations are credited, not new.
Neither the selected registry nor those packets provided a complete compiler
comparison for `0x2355610..0x23558f1`. This packet supplies that missing measurement
using an independently authored native-layout iterator collector, including
nonzero iterator starts, supplied previous cumulative gas and native-style
checked-subtraction panic. It does not modify the pinned public API.

`focused-inputs.json` preserves the selected component record, empty seed record,
reference and prior-contract identity. The registered reward crate has no external
Cargo dependencies; its files are pinned by earlier packets, so this work uses a
new packet-local candidate. Only rustc's standard library is required by the new
Rust code; no top-level crate, Cargo cache path or registry hash is proof input.

## Replay

From repository root, with installed tools listed in `tools.txt`:

```
python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-reward-collector/replay.py
sha256sum -c research/work-items/RE-011-i3922-evm-rpc-rebuild-reward-collector/MANIFEST.sha256
```

No arguments or network are required. The replay authenticates its manifest and
whole target digest, re-extracts the complete body/FDE/caller and relocation
records, compiles twice sequentially, tests only authored Rust, and compares the
results to the retained `comparison.json`. Temporary products are under `work/`.
Compiler invocations use relative source names with the packet as working
directory; no absolute machine path is embedded in the frozen source records.
`validation.txt` records repository and two isolated-root replays.

## Original observations and boundaries

All target addresses are linked ELF VAs, ends exclusive. The complete constructor
is `0x2355610..0x23558f1` (737 bytes, 179 decoded instructions). Its actual FDE at
`.eh_frame+0x4548f8`, and call at `0x2a20e11`, are retained in `target.json` with
complete body bytes and all direct conditional/unconditional branch offsets.
The replay checks every direct local jump lands on a decoded instruction start,
validates the unwind extent, and follows the real RELATIVE relocations for all
indirect calls. This is focused CFG/boundary evidence, not an ownership census.
The caller and prior fee-history source Location establish the allocation to
this RPC task; the originating code is the reth fee-history fork, not proof of
exclusive first-party ownership.

The native iterator descriptor uses transaction pointer +0, receipt pointer
+16, index +32, end +40, fee pointer +48 and previous cumulative +56. The candidate
leaves the intervening length fields unused, as the complete callee does; its
caller must establish valid arrays and an already zipped end. Transactions,
receipts and output rows have strides 336, 40 and 32. The selected fields and
output padding match the prior contract; padding is never compared as data.
Types of unused fields and original Rust type names remain inferred.

## Compiler-produced comparison and call closure

`candidate.rs` produces a complete symbol of **726 bytes**, versus **737** target
bytes. `comparison.json` retains both full extents/hashes, compiler options,
source relocation records, CFG edges and eight source call-site bindings.
Two sequential builds produce identical body and relocation records. There
are **no masks, no truncated comparison, no raw-equal claim and no aligned-byte
percentage**. Rust 1.95.0 uses opt-level 3, overflow checks, unwind panics and one
codegen unit. These are experimental flags, not a recovered whole-node build.

| Target call | Candidate relative call | Observation / remaining gap |
| --- | --- | --- |
| `0x23556ea`, slot `0x64df480` -> `0x6355830` | `+0xd4`, rust alloc | Candidate also calls allocator shim at +0xc4; target has no corresponding call. Candidate explicitly passes alignment 16. Wrapper ABI/implementation not equated. |
| `0x2355844` -> `0x231e050` | `+0x226`, reserve helper | Target passes element alignment 16 and size 32; compiler helper specializes these. Helper closure is unmeasured. |
| `0x23558a4`, `0x23558b3`, slot `0x64df848` -> `0x1681e40` | `+0x286`, `+0x295`, subtraction panic | Two checked subtraction exits; source Location data differs and is not masked as identity. |
| `0x23558c3`, slot `0x64df498` -> `0x141e264` | `+0x2a5`, allocation error | Both pass alignment 16 and allocation size 128; runtime implementation and failure behavior not compared. |
| `0x23558e3`, slot `0x64df4a0` -> `0x635de30` | `+0x2c8`, dealloc | Target passes EDX=0; source passes EDX=16. No wrapper normalization or equivalence assumption. |
| `0x23558ec` -> `0x63f0a50` | `+0x2d1`, Unwind Resume | External unwind runtime and LSDA/CFI identity remain open. |

The target uses explicit unsigned comparison/borrow branches in the fee-floor
paths; the compiler uses conditional moves in its first row and different
branch layout in subsequent rows. Register allocation and stack slots differ.
These are instruction/extent differences beyond relocation fields. Recorded
call-role correspondences are inferences, not verified callee identity.

## Controls and limits

1,338 deterministic fixtures compare authored Rust output with an independent
Python integer oracle of the previously established operand relations: 922
returns and 416 subtraction panics. Tests cover empty/exhausted iterators,
nonzero index and previous gas, underflow before/after allocation, u64 maximum
cumulative gas, repeated gas, u128 high limbs, cap-floor/cap-min boundaries and
lengths around initial allocation/growth boundaries. Layout assertions cover
sizes, alignment and every active descriptor/row field. Only valid memory
ranges are supplied; malformed pointers are not tested or accepted.

Four separately compiled Rust mutations are rejected: prefix threshold 2->3
(93 changed cases), wrapping fee floor (266), wrapping gas subtraction (416),
and early exhaustion (681). Three changed target branch displacements are
rejected by the CFG check after bypassing digest checks. The frozen compiler
body, actual relocations and target record are also checked exactly on replay.
These controls do not substitute for executing target code. Native capacities,
allocation failure, helper bodies, native exception propagation, caller ABI
integration, original type validity and whole fee-history behavior remain open.

This advances reproducible compiler comparison of one complete function, not
full identity or new arithmetic discovery. Next: recover the allocation/growth
wrapper contracts and compare a linked candidate without erasing the observed
alignment and allocator-shim differences.
