# RE-001 / #11388 / #3929: hyper-tls pending-state boundaries

Component: transport. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fadf2d3badc918016d2f1c26ffce01662` (fetched origin/main).
All addresses are ELF virtual addresses. New independently authored code is MIT.
No captured executable ran; no network operations or TLS calls were performed.

## Question and observations

What bounds and suspension state stores must an independent implementation of
`0x15d09e0` preserve? Existing dep-forks-hyper-tls-fork-proof and
join-licensing-proof packets already bind its outer/inner vtables; this packet
adds compiled, store-level comparisons for two suspension exits.

The actual `.eh_frame` FDE, located through `.eh_frame_hdr`, covers
`[0x15d09e0,0x15d14eb)`: **2,827 bytes, 572 linearly decoded instructions**.
Five `int3` bytes follow. All immediate branch destinations within that FDE
are decoded instruction boundaries inside it. These are FDE bounds, not a
claim that exception edges or the whole call graph have been resolved.
The `ret` at `0x15d1253` is not the FDE end: subsequent blocks include panic
and unwind code, through the final call at `0x15d14e5`.

Three relative jump tables select states from unsigned bytes:

| Future-relative byte | Table | State-to-entry (hex; index order) |
|---|---|---|
| `+0x39` | `0x469998` | `15d0a0e, 15d1358, 15d134b, 15d0a24, 15d0a55` |
| `+0x120` | `0x4699ac` | `15d0a87, 15d1374, 15d1365, 15d0ba3` |
| `+0xe0` | `0x4699bc` | `15d0bcd, 15d1383, 15d1392, 15d0c3c, 15d0f20` |

The first table's state 3 resumes the saved inner poll at `0x15d0a24`;
state 4 enters the nested selector at `0x15d0a55`. The state domains shown
are the selected table extents, corroborated by surrounding tables and
state writes; no behavior is asserted for out-of-domain bytes.

At `0x15d0a3c` the inner poll's output tag is compared with 2. Equality
reaches `0x15d0a46`: output's first u64 becomes 4 and AL becomes 3.
The shared store at `0x15d123c` writes AL to future `+0x39`.
At the later suspension suffix `0x15d12d1`, the saved pointer to future
`+0x120` receives byte 3, output's first u64 receives 4, and AL becomes 4
before the same shared state store. The immediately preceding block can
also set future `+0xe0` to 4; that earlier store is excluded from the common
suffix comparison because another path enters directly at `0x15d12d1`.

## Independent Rust comparison

`pending.rs` implements only these two established store projections, with
explicit valid/disjoint storage preconditions. Rust 1.95.0, opt-level 3,
overflow checks, ThinLTO, edition 2021, no dependencies. Two fresh compilations
produce identical objects and equal the archived `pending.o`.

The comparator statically reads MOV operands in each selected native path
and source object function. It rebinds native R12/source RDI to output,
native RBX/source RSI to future storage, and the validated saved stack slot
to future `+0x120`. It then compares ordered (object, offset, width, value)
stores. Both projections agree (2 and 3 stores respectively). This abstracts
register allocation and the native shared branch, **not byte normalization**.
No target instruction is executed or emulated and no helper is called.

Source bodies are 12 and 19 bytes. They are projections of a 2,827-byte
function, not candidate full bodies; no aligned-byte percentage, relocation
qualification, registerable byte window, or full-function equivalence is
claimed. Native payload words beyond output tag are deliberately untouched
by these slices. Interpretation as Pending/resume states follows prior poll
attribution and observed branch behavior; full Rust enum identities remain
unresolved.

## Reproduce and controls

From repository root on Linux x86-64:

```sh
p=research/work-items/RE-001-i11388-r6w26-hyper-tls-pending-states
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32; exact rustc version/options
and object/body hashes are in `measurements.json`. Replay compiles twice in
packet-local temporary directories, checks stored measurements and complete
raw disassembly, and removes its temporary files. `native.txt` includes the
complete bounded FDE with original instruction bytes; no operand masks.
`offline.log` preserves actual replay output.

Controls alter only in-memory evidence: output tag 4→5 and HTTP resume state
3→2 each break the store comparison. A table edge redirected to another
valid instruction in the same FDE fails the exact dispatch-map check.
These are comparator controls, not claims about malformed runtime objects.

Base `make doctor`, base `make verify`, and final `make verify` passed.
Final fetch observed `1183c359e4604db71899ca92b082cea5c0fc5e89`; the target
and both cited predecessor packets are unchanged from the research base.
The branch was not switched again or merged. Final verification log is
`work/w26-final-verify.log`; base verbose logs are retained under
`work/w26-doctor.log` and `work/w26-verify.log`. This work interprets direct
ELF bytes, not inventory/literal analysis; no inventory was changed.
Coordinator owns full-suite/catalogue validation. Ghidra is unavailable;
existing binutils, Capstone and pyelftools suffice for this bounded question.

## Remaining gaps

No full poll reconstruction: HTTP/TLS nested future layouts, payload variants,
allocations, helper implementations, unwinding/LSDA edges, external imports
and private source changes remain open. No gate change is requested. The
next bounded question is the return-layout/niche mapping across the helpers
at `0x15d1650` and `0x14cdfd0`, needed before compiling the complete poll.
