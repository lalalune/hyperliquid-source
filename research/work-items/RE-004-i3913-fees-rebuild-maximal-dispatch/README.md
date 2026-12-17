# RE-004 #3913: maximal fee-scan dispatch recovery

Component allocation: fees; shared Rayon-style scheduling specialization, **not
exclusive first-party fee logic**. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `b5663384aa2c48da1c31c6823a3d335b473ed28b`; inspected coordinator
reference `refs/remotes/coordinator/w12` = `28db14324bba70fec04fd2692ad2adbec7958044` (available snapshot).
The unrelated untracked packet was preserved; no fetch or branch change.

## New result and scope

Independently authored MIT Rust recovers the complete dispatcher at ELF VA
**0x3b917f0..0x3b91898**, conditional on declared helper and valid-pointer
contracts. The previous maximal-split packet ends at this opaque call.
The inspected catalogue has a same-extent, unmatched published-Rayon candidate
(`node115-i3929-hse2-3b917f0`), not a proof of helper bindings or this capture's
transport. The sibling split/TLS packet studies `0x3b91980` and its 200-byte
capture; that is not this 136-byte specialization. Neither is repeated here.
The exact catalogue row, fees component record and empty seed record are in
`focused.json`; changing global catalogue/registry files are not pinned inputs.

The new comparison checks **every instruction** in both complete streams:
46 target and 45 compiler instructions over eight Boolean TLS partitions
(four distinct routes). The candidate preserves the post-initializer TLS
reload, pointer indirection, queue offset, helper arguments, all 136 opaque
capture bytes, output-pointer return and ABI saved-register/stack restoration.
No captured code or compiler-produced code is executed.

## Original observations

`observations.txt` retains the complete 168-byte disassembly with bytes.
`focused.json` pins seven actual FDE/CIE pairs, the immediate caller edge,
helper-entry context, and three dynamic relocations. Replay authenticates the
whole ELF, each byte record, CIE encoding and PC-relative FDE extent. The full
CFG is checked, including branch targets and instruction coverage. FDE evidence
alone is not an ownership inference or a whole-component function census.

The caller at `0x44ec4e8` is in the already recovered maximal-range split
`0x44ec410..0x44ec59f`. Incoming RDI is output; RSI is a 136-byte capture.
The initial TLS access is `fs:[-0x488]`:

| Condition | Observed call and arguments |
| --- | --- |
| Initial TLS nonzero | `0x3b87660(out, capture, initial_tls)` |
| Initial TLS zero; reloaded TLS nonzero; registry matches | `0x3b87660(out, capture, reloaded_tls)` |
| Reloaded TLS nonzero; registry differs | `0x3b90750(out, registry+0x80, reloaded_tls, capture)` |
| Reloaded TLS zero | Copy exactly 136 bytes; `0x3f13ab0(out, 0x6474550, &{registry+0x80, copied_capture})` |

On initial TLS zero, slot `0x64e4e70` resolves via R_X86_64_RELATIVE to
`0x5bbc210`. Its result is a **pointer to the registry pointer**. Reloaded TLS
is checked at +0x110 against that dereferenced registry. The copy slot
`0x64df508` has R_X86_64_GLOB_DAT naming `memcpy`. The data slot `0x6474550`
relocates to `0x3ced370`; queued helper `0x3f13ac4..0x3f13ac8` clears EDI then
calls `[rsi]`. This records an actual indirect edge, without proving the
callee's implementation. All normal paths return the incoming output pointer.

The prior caller initializes only the first 129 capture bytes on one side;
this dispatch copies the entire 136-byte representation. `Capture` therefore
uses `[MaybeUninit<u64>; 17]`, and the queued frame is initialized by raw copy
and field writes, never by assuming all capture bytes contain valid values.
The final seven bytes remain opaque, including their initialization state.

## Implementation and comparison

`dispatch.rs` is standalone no_std Rust, without a new crate or dependencies.
`comparison.json` retains flags, versions, source/body hashes, original compiler
bytes, all seven compiler relocations, four-route checks and corruption results.
Two sequential rustc 1.95.0 builds agree on bytes and relocation records.
`RUSTC_BOOTSTRAP=1` enables only the compiler's `thread_local` declaration and
`-Z tls-model=initial-exec`; this is an explicit build assumption, not recovered
compiler provenance. No inline assembly or target-byte transplantation occurs.

**166 compiler bytes versus 168 target bytes: extent mismatch.** No aligned
raw-match denominator, normalized-byte credit or full identity is claimed.
`compiler.txt` is the complete candidate with actual relocation operands bound
for symbolic comparison. All compiler relocation fields are recorded and can
be restored to recover the original compiler bytes. Direct helper/data bindings
are checked against the target observations above. GOTTPOFF is bound to a
**symbolic GOT cell at 0x7001000 containing -0x488**; it is not a real target
GOT address or a reconstructed TLS layout. This allows comparison with the
target's relaxed immediate-offset TLS form without modifying instruction
opcodes or pretending that linking matches. No normalization masks are used.

`transfer.py` is a deliberately bounded symbolic instruction checker. It uses
named pointers and capture bytes, explicit normal-return call summaries and
caller-saved register clobbers. The eight partitions exhaust initial-null,
reloaded-null and registry-equality decisions, including irrelevant post-init
values when initialization is bypassed. Expected helper arguments are also
specified independently in replay. The independently compiled instruction
schedule is the positive control. Twenty-four negative controls cover both
TLS tests, reload/registry indirection, equality direction, queue/worker
fields, capture source/extent, helper destinations, callback, output pointer,
stack balance, truncation and extension. Six yield different summaries;
sixteen fail outside the checked instruction/memory domain; two fail extent
or CFG coverage. Unsupported forms are rejected, not claimed semantically
analyzed. This is conditional static validation, not runtime differential proof.

## Reproduce

From repository root, with Python, Capstone 5.0.7, pyelftools, binutils and
installed rustc 1.95.0 (no downloads):

```sh
python3 research/work-items/RE-004-i3913-fees-rebuild-maximal-dispatch/replay.py
(cd research/work-items/RE-004-i3913-fees-rebuild-maximal-dispatch && sha256sum -c MANIFEST.sha256)
make doctor verify > work/w28-maximal-dispatch-doctor-verify.log 2>&1
make reproduce > work/w28-maximal-dispatch-reproduce.log 2>&1
git diff --check
```

Replay has no required arguments and checks archived output plus the manifest.
It writes transient objects/results only under the current directory's `work/`.
For an isolated packet copy, `NODE115_ELF` may specify the same authenticated
ELF as a read-only input; no repository Python modules or historical Git objects
are needed. Replay was also run from two different absolute isolated roots
with only this packet copied and that explicit ELF input. `capture.py` records
the initial extraction procedure; replay independently verifies the focused
records and does not import it or require the repository extraction tools.
Exact final checks are in `verification.txt`. Full suite/catalogue stay with
the coordinator; no shared/generated files or gates are changed.

## Assumptions and remaining gaps

Valid aligned pointers, storage, lifetimes and Rust aliasing requirements are
assumed. TLS and initializer contracts must provide the observed pointer
shapes; local/foreign/queued helpers must return normally without retaining
stack pointers. The checker preserves opaque bytes, not their eventual use.
Unwinding, cancellation, scheduling, output payload writes, allocator/TLS
layout identity and helper equivalence remain unresolved. The callback's
resolved address does not establish source identity. The target's original
Rust names and precise dependency version remain inferred.

Next recover `0x3b87660`'s maximal-split local job/result behavior, retaining
this now-checked dispatcher call state as its input boundary. No whole fee
schedule or node-equivalence claim follows from this packet.
