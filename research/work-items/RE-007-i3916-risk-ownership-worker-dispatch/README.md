# RE-007 #3916: mark-collection worker dispatch and closure ownership

- Component: risk; static ownership proof, not an implementation or identity claim.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Checkout baseline: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Authored files: this new packet only. No source, registry, prior evidence or gate edits.

## Question and overlap

The existing [mark-collect packet](../RE-007-node115-risk-mark-collect/README.md)
records five extent mismatches and calls the inlined worker selection a scratch
inference. Its execute callbacks have no direct callers. The
[funding-collect packet](../RE-014-funding-collect-115/README.md) already covers
the element loop; repeating that work would not resolve the scheduling ownership.
The location-edge packet `RE-001-node115-loc-edge-24e5f2c` covers the bounds panic.
The seed catalogue is bound to #115 and explicitly contains no inferred
reference-address seeds. The existing byte-window entry for `0x29f9d30` is still
an extent mismatch (565 source bytes versus 808 target bytes).

This packet resolves the missing **address-taken callback edges and complete
closure wiring**, including the worker lookup performed again after global
registry initialization. Names follow the licensed, repository-vendored
rayon-core 1.12.1 `src/registry.rs` at lines 487–559 and 940–958; its hash is
recorded. Matching this structure does not establish the target's Rayon version.

## Observations

All coordinates are original ELF virtual addresses. `observations.json` records
full FDE body hashes, sizes and instruction counts; `instructions.tsv` retains
selected original bytes and decoded instructions. Seven complete FDE ranges
were decoded with Capstone, and every direct conditional/unconditional branch
inside each range was checked to land at a decoded boundary in that same range:

| Start | End (exclusive) | Bytes | Role inferred from wiring |
|---|---|---:|---|
| `0x24e5d00` | `0x24e5f87` | 647 | Element fold |
| `0x29f9d30` | `0x29fa058` | 808 | Split/leaf helper with inlined worker selection |
| `0x2951bf0` | `0x2952242` | 1618 | Join closure, two recursive calls to helper |
| `0x295a450` | `0x295a65d` | 525 | Cold dispatch wrapper |
| `0x295cf20` | `0x295d126` | 518 | Cross-worker dispatch wrapper |
| `0x2a15d80` | `0x2a15faa` | 554 | Cross-worker job callback |
| `0x2a17750` | `0x2a17900` | 432 | Cold job callback |

The helper's split path loads TLS at `fs:-0x488` (`0x29f9e17`). If nonzero,
it calls join `0x2951bf0` at `0x29f9eb7` with `ecx=0`. If zero, it calls through
GOT `0x64e4e70` at `0x29f9e3f`. The relocation is symbol-zero
`R_X86_64_RELATIVE` to `0x5bbc210`; no unrelocated GOT word is used as proof.
It then loads the registry from `[rax]` and **re-reads the TLS worker pointer**
at `0x29f9e48`:

| Condition after registry call | Path |
|---|---|
| Worker still null | `0x29f9fee -> 0x295a450` (cold) |
| Worker nonnull, `[worker+0x110] != registry` | `0x29fa04e -> 0x295cf20` (cross) |
| Worker nonnull, registry equal | `0x29f9eb7 -> 0x2951bf0`, flag 0 |

Both wrapper paths pass `registry+0x80` in `rsi`. The direct path passes the
worker in `rdx`. These are instruction observations, not assertions that all
routes are reachable in an ordinary invocation.

The cold wrapper takes the address `0x2a17750` into `rsi` at `0x295a4d6` and
passes the job pointer in `rdx` at its call to `0x5bbfe20` (`0x295a4e5`). The
cross wrapper similarly takes `0x2a15d80` at `0x295cfb3` and calls `0x5bbfe20`
at `0x295cfc0`. Thus missing direct calls to the execute bodies do not leave
these two callback owners unknown. The shared callee is consistent with job
injection; its internals are outside this proof.

### The closure really is shared

Let `S` denote the helper's stack pointer after its prologue. The straight-line
construction blocks on all **four** routes have identical eleven-qword
provenance (88 bytes), starting at `S+0x10`:

| Closure offset | Value |
|---|---|
| `+0x00` | pointer `S` (saved original total) |
| `+0x08` | pointer `S+8` (saved half) |
| `+0x10` | pointer `S+0x68` (updated split budget) |
| `+0x18` | `ids + 8*half` |
| `+0x20` | slice length minus half |
| `+0x28` | capture pointer |
| `+0x30` | pointer `S+8` (also half, **not** original total) |
| `+0x38` | pointer `S+0x68` |
| `+0x40` | original ids pointer |
| `+0x48` | half |
| `+0x50` | capture pointer |

`half` comes from `rsi >> 1`; the original ids pointer is `r9`. Original slice
length and capture pointer are the first and second stack arguments, loaded
at post-prologue `S+0xe0` and `S+0xe8`. The checker verifies these definitions.
An initial draft expected the original total again at closure `+0x30`; the
provenance assertion rejected it. Following the last definition of `rax`
shows the repeated pointer is to half. The corrected table is directly checked.

MOV def/use checks additionally account for **every qword**, not only matching
sizes: the cold wrapper copies the closure to job `+8`, the cross wrapper to
job `+0`, and both callbacks copy all 88 bytes to their stack `+0x60`. That
pointer becomes `rsi` at the call to the same join body `0x2951bf0`;
`ecx=1` in both callbacks. The join's direct calls at `0x2951da8` and
`0x2951f82` both return to helper `0x29f9d30`. This closes the selected
helper/wrapper/callback/join ownership chain.

## Reproduce and verification

Run from the repository root in the authorized Linux checkout:

```sh
make -j2 doctor verify > work/worker23/doctor-verify.log 2>&1
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-007-i3916-risk-ownership-worker-dispatch/check.py
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-007-node115-risk-mark-collect/verify.py
sha256sum -c research/work-items/RE-007-i3916-risk-ownership-worker-dispatch/MANIFEST.sha256
```

`check.py --write` regenerates only this packet's observations and excerpts.
It uses the existing mark-collect `Target` reader (hash recorded) for authenticated
ELF/FDE reads. Dependencies: Python 3.12.3, Capstone 5.0.7 and the repository's
Python tools. GNU objdump 2.42 Intel-syntax inspection informed the initial
reading; replay does not depend on textual objdump output.

`make -j2 doctor verify` exited 0: analysis ready, exact rebuild not ready;
39 imported files and pinned repositories verified, 9654 prior packet manifests
and 70560 entries checked, with one reported grandfathered row. Full suite and
catalogue validation remain with the coordinator. No inventory or literal
analysis was changed or interpreted; `make reproduce` was not required here.

The focused check passes seven FDE/decode checks, twelve selected direct edges,
two address-taken callback edges, four identical closure constructions and four
complete closure copies. Nine controls reject two non-FDE boundaries, a
truncated decode, wrong cold/cross callback addresses, wrong join callee, wrong
injected flag, a displaced closure field and an overlapping job vector store.
Mutations are decode-only copies in memory; no original artifact is modified.
`offline.log` preserves the focused result and the prior mismatch verifier.

The checker is static def/use analysis of explicitly selected MOV/LEA slices;
it does not execute or emulate captured instructions, choose branch conditions,
run target callbacks, or model threads. No builds or captured execution occur.

## Results, limitations and next question

The previously inferred inlined worker selection and callback ownership now
have replayable binary evidence. All five original source/target extent
mismatches remain: 636/647, 565/808, 1218/1618, 543/554 and 690/432 bytes.
There are no normalization masks, new compiled-byte matches, full-scope claims,
or gate changes. Static FDE membership is not a complete function census.

The entire scheduler, TLS initialization semantics, injector, unwinding/LSDA,
allocator, latch internals, indirect calls and global data ownership remain
outside this proof. Address-taking proves callback association, not runtime
execution. Version attribution remains inferred. The direct path uses flag 0;
callback paths use flag 1, consistent with the public registry implementation.

Next: use this closure map and proven inlining boundary to compare an independently
compiled helper that inlines worker selection; retain its complete extent and
all differences. The fold's remaining 11-byte discrepancy and the join clone
question still need independent work.

## Main freshness limitation

The required initial `git pull --ff-only origin main` failed with
`fatal: fetch-pack: invalid index-pack output`. Before committing,
`timeout 120 git fetch origin main` exited 124 with no output. The available
cached `origin/main` is `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`;
`git diff --name-only HEAD origin/main -- research/work-items` showed no differing
risk/funding/#3916 packet paths, and the scoped history comparison showed no
new mark-collect changes. This is an overlap check against available local Git
objects, **not** successful validation against freshly fetched main. Coordinator
must check freshness when integrating. Neither failed network operation is
counted as passing validation.
