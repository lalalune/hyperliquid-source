# RE-012 #3927: compiled native send cancellation

Component: node-runtime, peer queue cancellation. Target: Linux x86-64 hl-node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54` (coordinator snapshot).
Independent MIT Rust compiler experiment; no source crate, prior packet,
registry, generated file or gate changes.

## New gap addressed and overlap

The preceding `RE-012-i3927-node-runtime-rebuild-send-cancel` recovers this
function through logical effects and explicitly leaves native layout, Rust
unwinding and compiled instructions open. This packet tests a native ownership
candidate against the actual target, rather than repeating that effect
implementation. The earlier writer-enum increment is unrelated and is not
restored or counted. Current component/catalogue/seed records and adjacent
peer queue and transport packets were inspected: the empty seed catalogue
supplies no function attribution; transport Stream/Traffic/Compression drops
are already recovered and excluded. Node-runtime owns the peer queue caller.

**Result: 57,728 compiled/target trace agreements and native layout/unwind tests;
295-byte compiler candidate versus 312-byte target. This is an extent mismatch,
not a byte match. Zero aligned-byte credit and no full-scope gate request.**

## Original evidence and coordinates

The target's actual FDE is `[0x2ca5820,0x2ca5958)` in ELF virtual addresses,
file offset `VA - 0x1000`. The caller's LEA at `0x2ca4156` supplies parent+0x1b0,
and its call at `0x2ca415d` reaches the selected FDE. The existing send-cancel
packet preserves the original complete 312-byte disassembly. This replay reads
and authenticates those bytes directly; it does not trust that transcript.
`results.json` retains original FDE/LSDA records, caller bytes, target and
helper hashes, candidate raw bytes, actual compiler relocations and tool versions.
`candidate.txt` is the complete decoded compiler body after reference placement
at the original virtual base, for static comparison only.

The already observed layout is expressed with native Rust fields: optional
buffer +0x68, first buffer +0x80, driver +0x168, reference pointer +0x170, timer
+0x178, ownership byte +0x2f9 and four suspension bytes +0x2fa/+0x300/+0x309/+0x310.
Native tests assert these offsets, reference arithmetic and actual destruction
order. Rust `Option<Vec<u8>>` and `Vec<u8>` layouts are compiler-specific;
this experiment is pinned to the recorded rustc, not a stable public ABI.

All 11 candidate reference operands are real object relocations with addend -4:
GOTPCREL final-driver slots `0x64dfdb8` and `0x64dfdc8`, allocator slot
`0x64df4a0`, termination slot `0x64df4c0`, PLT32 timer `0x2ca0790` and resume
`0x63f0a50`. The target's dynamic relocations resolve the slots to `0x5ce86d0`,
`0x5ce8da0`, `0x635de30` and `0x1680cab`; the resume import is independently
checked as `_Unwind_Resume`. These are call-role bindings, not proofs of callee
internals. The compiler timer wrapper stands for that boundary, not a rebuilt
timer. Placement changes only relocation operands; it cannot and does not
make the unequal extents equal. There are no byte normalization masks.

## Implementation and comparison

`native.rs` uses real atomic decrement/release ordering, a two-variant driver,
RAII timer cleanup, ownership-byte guards, native Vec drops and compiler-generated
exception cleanup. The hot-path second buffer explicitly excludes the raw
sentinel before dropping Vec storage; unwind cleanup uses Option's ordinary
destructor. This is independently authored from static layout/effect evidence,
with MIT ownership-pattern reuse from queue-timeout-drop/receive-drop.

The ordinary Option-only alternative is rebuilt as a negative control and its
extent, raw/source hashes and concrete raw-capacity counterexample are retained.
It agrees on valid allocation capacities but compiles a signed-positive normal
predicate, missing the target's non-sentinel negative raw domain. Those values
are static predicate controls, never constructed as valid native Vec objects.
The final candidate's LEA/TEST hot predicate is equivalent to the target's
NEG/JO/JAE across the sampled raw boundaries, but uses different instructions;
register allocation and branch locations also differ. This is not a source
identity claim. Early exploration also exposed a section-symbol relocation
with an empty symbol name; replay now resolves its ELF section name explicitly.

Two fresh optimized object builds produce identical body bytes, relocation
records and exception bytes. The checker interprets every target and candidate
instruction and actual LSDA call-site table with strict byte memory reads,
helper argument checks and caller-saved-register clobbering. Its small x86
interpreter is MIT reuse from send-cancel, strengthened here with those memory
and clobber checks. All 80 target instructions/26 conditional edges and all
73 candidate instructions/24 conditional edges are exercised. Calls remain
contract stubs; stack prologue/epilogue preservation is abstracted. The actual
artifact and relocated compiler bytes are never executed.

The 57,728 cases cover all 256 values independently at each of five byte
predicates, active/inactive gate combinations, both drivers, reference counts
0/1/2/u64::MAX, zero/small/isize-max/sentinel/negative capacity boundaries,
all single faults and both final-driver/timer double faults. Comparison includes
helper order/arguments, reference count, ownership flag and unwind token or
termination. Nine instruction mutations, three independent LSDA landing-pad
removals and a wrong final-driver GOT binding each have distinguishing witnesses.

Separately, rustc test executables at opt-level 0 and 3 each execute 3,456 valid
native cases, including actual catchable Rust panics in driver/timer helpers,
real allocation cleanup and offset assertions. Test builds delegate allocation
to System and observe the two selected buffer frees without allocating in the
observer; production comparison emits an allocator *boundary*, whose allocation
entry returns null and whose deallocation calls the observed external interface.
It is not a usable general allocator or integrated runtime. Native double-panic
abort is tested only through static compiler/LSDA interpretation. Native tests
never use invalid enum discriminants or invalid Vec capacities.

## Replay and verification

From repository root, with installed Python/Capstone/pyelftools and rustc 1.95:

```sh
python3 research/work-items/RE-012-i3927-node-runtime-rebuild-send-native/replay.py
(cd research/work-items/RE-012-i3927-node-runtime-rebuild-send-native && sha256sum -c MANIFEST.sha256)
rustfmt --edition 2021 --check research/work-items/RE-012-i3927-node-runtime-rebuild-send-native/native.rs
git diff --check
```

The no-argument replay builds serially, writes only ignored `work/` products,
and compares new receipts to committed results. `--record` is the explicit
recording mode. `make doctor verify` passed before edits; compact final receipts
are in `verification.txt`, verbose logs under `work/`. Full-suite/catalogue
verification is assigned to the coordinator. No inventory/literal interpretation
changed, so `make reproduce` is not applicable. No networking, captured execution,
keys, services or external state were used.

## Limitations and next question

The candidate is a complete local ownership experiment, not an integrated peer
queue implementation. Exact original Rust types, helper internals, timer/runtime
ownership, allocator closure, concurrency beyond the emitted atomic operation,
full native unwind metadata identity and whole-node equivalence remain open.
Finite case agreement is not universal proof. Next: determine the source and
compiler conditions responsible for the remaining register/branch/extent
mismatch, without padding or transplanting target instructions.
