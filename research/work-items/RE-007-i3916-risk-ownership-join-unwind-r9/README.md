# RE-007 #3916: join unwind ownership and panic-recovery helper

Component: risk. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `de52b99cd975910164b7597d1e4d1a78dbbd45f7`.
Static observation plus explicitly inferred dependency names; no gate change.

## Missing proof and overlap

The existing mark-collect packet has five extent mismatches. Worker-dispatch
proves closure wiring, pending-job-drop proves the pending result destructor,
and worker 23's retained `34522fd03` implements split/reduce. None closes the
join's catch/cleanup selection or the indirect helper at `0x295218d`.
We checked recent #3916 history, retained worker branches, packet README address
references, the relevant byte-window rows and the #115 seed catalogue (empty).
The join is already an extent-mismatch candidate; `0x5bc0aa0` has no byte-window
row or prior packet README address hit at this baseline. No coverage is added.

This packet resolves that call through the ELF RELATIVE relocation to the
complete **159-byte helper `[0x5bc0aa0,0x5bc0b3f)`**, and establishes how the
**1618-byte join `[0x2951bf0,0x2952242)`** selects its cleanup owners. Both full
FDEs, all direct branch destinations and both LSDAs are checked. The compact
selected original instructions and raw LSDA bytes are retained; no dump of
unrelated functions is included. All addresses are original ELF virtual addresses.

## Binary observations

Join FDE record: `0x115b8c8`; LSDA: `0x243f84`. Helper FDE record:
`0x13c6bac`; LSDA: `0x3fbbe8`. There are 407 decoded instructions and 63
intra-FDE direct branch edges. Each of 37 calls is classified against the LSDA:
three join calls (`0x295203a`, `0x295214a`, `0x2952159`) are outside its call-site
rows. An absent row is kept distinct from an explicit row with zero landing pad.
Neither is claimed to prove that the callee cannot unwind.

The first recursive call (`0x2951da8 -> 0x29f9d30`) selects landing
`0x2952156`, action 3: signed filter +1, no next action, and a null type-table
entry. This is the catch-all arm. The second recursive call (`0x2951f82`)
selects `0x2952154`, action zero: cleanup only. Cleanup calls at `0x29521ac`,
`0x29521b8`, `0x29521ca` select action 1 (signed filter -1, empty specification)
and landing pads that call the same target `0x1680cab`. These action records
are parsed as signed filters, not mistaken for unsigned type indices.

Let S be the join's stack pointer after its prologue. S+0x20 holds the completed
left list, S+0x40 the inline job's copied result, and S+0xb0 the pending job.
The following are checked control-flow and argument observations:

| Landing(s) | Cleanup sequence before resuming saved exception |
|---|---|
| `0x2952195` | Pending job via `0x29e0d90(S+0xb0)` |
| `0x295211b`, `0x295219a`, `0x295219c` | Left list via `0x2e4bc60(S+0x20)`, then pending job; bpl=1 |
| `0x2952152`, `0x2952154`, `0x29521a4` | Copied result via `0x29ea530(S+0x40)`, then left list; ebp=0 skips pending job |
| `0x295211d` | Free dynamic copied-result allocation if size nonzero, then left list; ebp=0 |
| `0x29521dd` | Inline left-list cleanup, then resume; null head skips loop |

The snapshot retains all instructions for these selection blocks and the complete
body hash. The inline list loop's detailed element/free semantics are existing
pending-job/split-reduce evidence, not a new complete allocator proof here.

### Newly resolved panic-recovery dependency

At `0x2952156` the caught exception in rax becomes rdi to the indirect call
through `0x64dfe88 -> 0x5bb19f0`. Its return pair rax/rdx becomes rdx/rcx for
`0x295218d`; rdi is the saved worker, and rsi is S+0x100. Between these calls
the target decrements a global counter and TLS counter and clears a TLS byte.
These are observed updates; the catch conversion helper/TLS protocol is not
implemented or fully identified here.

`0x295218d` uses slot `0x64e6cb8`, symbol-zero R_X86_64_RELATIVE, addend
`0x5bc0aa0`. The callee saves payload data rdx in rbx, metadata rcx in r14:

* Read `[rsi+8]`. Value 3 skips waiting. Otherwise pass `rsi+8` to the call
  through `0x64e6cb0 -> 0x5bbbb60`, preserving the incoming worker in rdi.
* Both paths pass the original payload pair to `0x64e6ca0 -> 0x5bbebc0`.
  No ordinary return exists. The join's continuation is `ud2`.
* Only the wait call has cleanup `0x5bc0acd`. Save its new exception in r15;
  call the original payload's metadata slot 0 if nonzero. Free original data
  only if metadata size at +8 is nonzero. Then resume **the new exception**
  via `0x63f0a50`, not the original payload.
* If that destructor unwinds, landing `0x5bc0b0f` repeats the allocation-only
  cleanup and calls `0x1680cab`; it never calls the destructor again. Both
  cleanup paths use flags `tzcnt(alignment)` if unsigned alignment > size or
  alignment >= 17, otherwise zero. Both frees resolve `0x635de30`.

The licensed vendored Rayon 1.12.1 `src/join/mod.rs` describes
`join_recover_from_panic(worker, latch, err)`: wait for the sibling before
resuming the original panic. The newly resolved helper agrees with that
structure and the observed call arguments. This is **role attribution**, not
proof of Rayon version, concrete payload types, or source/byte identity.
The source and reused readers' hashes are recorded in observations.json.

## Replay and validation

From repository root, no arguments:

```sh
python3 research/work-items/RE-007-i3916-risk-ownership-join-unwind-r9/replay.py
sha256sum -c research/work-items/RE-007-i3916-risk-ownership-join-unwind-r9/MANIFEST.sha256
```

Replay resolves its inputs relative to its own file, authenticates #115, checks
actual FDEs, decode completeness, every direct branch, all 23 LSDA rows/actions,
cleanup arguments, seven RELATIVE slots and ten selected references, and compares
the deterministic records. `--write` explicitly regenerates only this packet's
observations. No tracked-file writes occur with no arguments.

Twenty in-memory negative controls reject truncated LSDAs, wrong filters,
nonempty exception specifications, changed protected ranges, missing landing
boundaries, two non-FDE starts, wrong cleanup flag/slot/branch, latch value/offset,
alignment threshold and optional-destructor guard. Positive static boundaries
include latch 3, absent destructor, zero allocation size, and both sides of the
alignment guards. No captured code or behavioral emulation is executed.

Tools: Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42
(Intel syntax for initial bounded inspection). Original checker attempts rejected
an erroneous assumption that the helper's negative-only action table had a
positive type entry, and a guessed wait-helper addend. The actual type-table
layout and relocation (`0x5bbbb60`) are retained; neither failure was bypassed.

`make doctor verify` passed: analysis ready, exact rebuild not ready; 39 imported
files/pins and 10123 packet manifests / 73402 entries verified, zero grandfathered
rows. Verbose logs: ignored `work/worker23/doctor-verify.log`. Focused replay,
prior pending-job/worker-dispatch/mark-collect checks and `git diff --check` pass;
compact output is in offline.log. Final `make -j2 verify` also passed
(10124 manifests / 73407 entries). Replay also passed from `research/`, confirming
that it does not depend on the current working directory. Full suite and catalogue are coordinator-owned.
No inventory/literal interpretation changed; `make reproduce` is not required.

## Remaining gaps

Rust implementation/two-build comparison: not performed. No normalization masks,
byte equality, behavioral equivalence or full scheduler identity are claimed.
All five original trial comparisons remain unequal. The latest inspected main
`b2ebe0cd1d76501f989f9c9251794657670d54b6` replaces the two callback registrations
with dependency matches; three mark-collection registrations remain extent
mismatches, including the fold's 11-byte discrepancy. Its packet README search
adds no helper/landing-address overlap, and all three imported source files are
unchanged. The updated callback attribution is not credited to this packet. Payload vtable targets, wait helper internals, catch
conversion, panic counters, concurrent latch validity and all indirect callback
identities remain unproved. This closes the selected join cleanup routing and
one concrete helper ownership/role gap, not the complete RE-007 acceptance gate.
Next: independently reconstruct this 159-byte helper with its concrete wait,
resume and dynamic-drop ABIs, retaining complete unwind and extent differences.

Freshness limitation: the pre-commit fetch was slow; an explicit
`timeout 20 git fetch origin main` retry exited 124 (no other diagnostic).
The updated remote-tracking tip `b2ebe0cd1` was inspected as above; this is not
claimed as a successful completion of that final retry. Initial fetch allowed
creation of this branch from `de52b99cd9`. No merge, rebase or push occurred.
