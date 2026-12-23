# RE-009 · #3923 step 2 B · Checkpoint dispatch and unwind

Issue lalalune/hyperliquid-source#3923, worker B.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `81c2cd1ca70fb5a73e6bc1c83bfb6599384b1445`. Component
`abci` for the two checkpoint calls. All addresses are ELF virtual
addresses. This packet proposes one **unmatched** comparison and no gate.

## Evidence

The [selector rebuild](../RE-009-node115-abci-end-root/README.md)
already accounts for both 2,140-byte selectors. The [history rebuild](../RE-009-i3923-abci-rebuild-retention-wrapper/README.md)
covers both inserts. The earlier pair covered Pc writers and Locus
dispatch tables. The [input trace](../RE-008-l1-hash-input-115/README.md)
found both calls to the digest operation. The [emulator](../RE-009-i3923-eob-root-selector-emulation-115/README.md)
labels their wrapper `linked_digest_rayon` and forwards it to the operation.
The [Foundation comparison](../RE-001-node115-blocking-references/README.md)
surveyed the wrapper. Its [scheduler follow-up](../RE-002-node115-foundation-scheduler-setup/README.md)
excluded this unusual single-location case from the outlined setups.

The new question is what happens between the mode test and those calls,
especially when work fails. Both selectors set EDX to one and pass RSI
equal to RSP at 0x5a080b9 and 0x5a08919. Both call
**[0x452aab0, 0x452aeb9)**. Its indexed FDE starts at 0x12aa918.
The compiler and target support Tokio `block_in_place` here. The entry,
queue handoff, nested call and reset behavior are consistent with a
synchronous operation on the invoking thread. Startup of a replacement
worker at 0x452acd2 is separate from the digest operation.

| Observed decision | Target result |
|---|---|
| EDX zero at 0x452aac4 | Direct work at 0x452ac61, bypassing TLS. Neither selected caller passes zero. |
| No worker, context +0x46 equals 2 | Same direct call, including nested blocking. |
| No worker, context +0x46 equals 0 | 0x452ac1f branches to 0x452ae25. The 65-byte runtime rejection at 0x7d3def is formatted with base/src/u.rs line 531 column 9. No call to work. |
| Worker core present | Wake deferred tasks, move any local LIFO task through the queue with capacity 256, publish the core, then request worker handoff. The call uses the Location for Tokio worker.rs line 489 column 9. |
| Suspension selected | Save budget and entry state, set entry state to 2, call work at 0x452ad4f, check and restore the previous state, then conditionally call 0x5cfa9d0. |

Both work calls pass the original output and four-word capture to
0x457cf60. The distinction is visible even when work unwinds. The direct
call has no pad. The suspended call is in [0x452ad49, 0x452ad54), with
pad 0x452ae74. It passes RSP+0x20 to the runtime reset via 0x64e61d8
and then RSP to the worker reset via 0x64e61e0. The latter resolves to
0x5ce9880. Its eligible path tail-jumps to 0x5cfa9d0. The two reset slots
and the scoped helper already have their own comparisons. No helper,
caller or guessed type earns additional coverage here.

## Implementation and comparison

[checkpoint.rs](checkpoint.rs) uses the existing `run_maybe_blocking`
and models the capture as a slice, a raw digest reference and a height
reference. [run.sh](run.sh) extracts the repository's unchanged
`compute_linked_l1_digest` function and builds it with the local
node115-abci-blake3 crate. Height is metadata. The timing and logging
body stays outside the comparison. The only Cargo graph used is the
[existing locked MIT probe](../RE-001-node115-foundation-blocking/Cargo.toml)
for Tokio 1.53.1. The actual application graph and nominal types are unknown.

Two separate serial release builds use rustc 1.95.0, LLVM 22.1.2, 64
dependency codegen units, three adapter units, overflow checks, PIC rlib
and ThinLTO driver. Four adapter units in an exploratory stand-in left a
652-byte wrapper with the scheduler still outlined. Three units alone
put the deferred wake loop inside the wrapper and left queue push outside.
The recorded build first discovers the queue symbol in the rlib and
applies LLVM's alwaysinline attribute to that function through rustc.
The driver sets the inline threshold to 120. These are experimental
compiler inputs. They leave wake and spawn as calls and expose the queue
handoff loop. No dependency source was edited.

| Whole body | Size | Instructions | LSDA call-site entries |
|---|---:|---:|---:|
| #115 | 1,033 | 231 | 18 |
| Rust, before and after placement | 1,093 | 248 | 19 |

The candidate fails both complete comparisons. There is no aligned byte
score or shared mask. [compiler.bin](compiler.bin) is the complete
unplaced STT_FUNC section. [records.json](records.json) preserves target
and placed bytes, hashes, both exception tables, relocation roles,
destinations, GOT resolutions, incoming calls and branch pairs. Symbol
labels omit compiler-private suffixes. The raw instruction bytes are
unchanged. [candidate.json](candidate.json) proposes an extent mismatch
only. The allocation follows the ABCI use. The common utility Location
and Tokio code leave attribution shared with Foundation.

[verify.py](verify.py) binds 19 PC32, 12 PLT32 and 17 GOTPCREL fields
using S−4−P, including three references from the outlined worker reset.
One GOTTPOFF reference undergoes the x86-64 register-preserving
initial-exec to local-exec rewrite with displacement −0x1130. These are
conditional placements using observed target addresses. Independent link
layout, path strings, vtables and helper identity remain open.

The comparison pairs 197 instructions, checking 36 branch destinations
through the dispatch, refusal and restore paths. Each branch record maps
source offset to source destination, target offset and target destination.
Offsets are relative to the respective function. It checks decoded
operands with the register assignment RBX→R14, R14→RBX, R12→R13 and
R13→R12 outside the save/restore list. It checks separate materialization
of RSP+1 for the saved budget. These are structural checks with no
machine-code identity credit. The compiler expands worker reset in the
unwind path while the target calls it. Target 0x452ae6d shares the
panic call at 0x452ac50. Rust emits a separate call. Both TLS errors
enter the worker cleanup. The distinct registers, cold branches and
exception encodings remain visible in the raw records.

Both 80-byte FDEs give the same six saved-register rules. The verifier
decodes 15 canonical frame address changes in each, checking each change
against its own push, stack adjustment, pop or return. The first restoring
advance is 0x1b4 in the compiler record and 0x1af in the target. Both land
immediately after the 56-byte stack release, five bytes apart. The rest
of the CFI opcode stream agrees. The initial PC, LSDA pointers, CIE
back-references, extent and personality placement remain separate.

The compiler and target both supply the runtime refusal, the missing
parker assertion, the exit-state message and the two-byte format descriptor.
The compiler's adapter call site is checkpoint.rs line 28 column 16.
Assigning it the observed base/src/u.rs Location is a role mapping.
This leaves the source Location data unequal.

## Reproduce

From the repository root on Linux x86-64 use the toolchain above,
GNU nm, Python 3.14.10, Capstone 5.0.7, pyelftools 0.33 and the locked
public archives and sparse index entries already in the local Cargo cache.
The script stages them in ignored worker scratch. No registration or
whole-tree revision is required for replay.

```sh
p=research/work-items/RE-009-node115-i3923-step2-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh"
python3 -B "$p/verify.py" --survey
```

The optional survey recursively expands the current registry independently
of replay. At the original base 1,137 files contained 131,721 windows.
A live recheck at `724f3d16415d4a506ae8443035b59711a1751aa5` found
1,145 files and 131,752 windows. Both had zero intersections with this
FDE. The empty seed catalogue offers no additional address claims.

## Results and limitations

[tests.rs](tests.rs) exercises synthetic inputs against an existing
[independent reference vector](../RE-009-node115-linked-checkpoint-digest/reference.py).
The tests check the active span with trailing backing bytes, height
independence, high mode bits, pre-work rejection, worker nesting, panic
and reuse. Only the authored Rust tests exercise this logic. The captured program
and the linked probe driver never run. The test build adds a thread-local work
counter and a synthetic panic. The compared library omits these hooks.

[validation.log](validation.log) records the build and controls. The
verifier rejects each field mutation, both extent changes, a call swap,
seven compiler and two native control/data mutations, two changes to
the landing pad and one to the CFI advance. Shared
make checks belong to the coordinator. No network, PR or runtime capture
checks were attempted. No authenticated checkpoint, integrated node,
root equality, or full runtime equivalence follows. The next compiler
question is which inlining context keeps the exceptional reset outlined
while retaining the normal reset inline.
