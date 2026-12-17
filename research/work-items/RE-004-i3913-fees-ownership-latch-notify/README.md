# RE-004 #3913: fee callback completion latch notification

- Component: fees, via Rayon latch and Rust synchronization dependencies; worker 27.
- Sole target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `e7f2bbb1a` (previous alternate-job result packet), left unchanged.
- Question: what does its unresolved completion call `0x3716780` publish,
  and how does its guard release on normal and exceptional paths?
- Observations: ELF instructions, FDEs, LSDA, relocations and source Location.
  Names such as completion, mutex and poison are semantic interpretations.
  No first-party fee byte credit, full scheduler identity or gate requested.

## Prior work and scope

The split-TLS and job-result packets already establish callback construction
and result replacement. This packet follows the job-result packet's explicit
next question. Fetched main `42a0081a4` contains split-TLS; its packet summaries,
contracts and tests had no `3716780` or `36ce7a0` recovery. The seed catalogue
is bound to this digest and has no inferred reference-address seeds.
`RE-002-node115-elf-panic-tls` already establishes the TLS predicate and global
counter. They are context here, not newly recovered functions.
The pre-commit fetch advanced the observed main to `5314014a3`; the same
focused overlap search remained empty. The fee component catalogue and
`RE-004-node115-fees-mapped-inventory/records.json` were inspected; that
inventory does not list either newly resolved helper.

Two new complete FDEs are `0x3716780..0x37168b1` (305 bytes) and
`0x36ce7a0..0x36ce7f2` (82 bytes). Coordinates are original ELF VAs, ends
exclusive. Two contextual FDEs are callback `0x371c310..0x371c56d` (605 bytes)
and predicate `0x5c9f140..0x5c9f14e` (14 bytes). All 1,006 bytes decode fully;
internal direct branches land on decoded instruction starts. This is a static
body accounting denominator, not an implementation identity denominator.

## Established contract

The callback calls old-result cleanup at `0x371c482`, finishes writing the new
64-byte result at `0x371c4aa`, loads the pointer at context `+0x40`, and calls
the notifier at `0x371c4b2`. The Location used by the notifier resolves to
`z_vendor/rayon-core/src/latch.rs:267:42`, supporting dependency ownership.
The other alternate callback has a different completion path; this result
does not establish its registry/latch protocol.

The notifier receives a pointer with the following observed layout:

| Offset | Observed access |
| --- | --- |
| +0 | 32-bit lock word, compare-exchange 0 to 1; fallback `0x5c843b0` |
| +4 | byte checked before completion; nonzero enters unwrap failure |
| +5 | completion byte stored as 1 |
| +8 | 32-bit sequence incremented atomically, wrapping at `0xffffffff` |

After acquisition, the notifier samples the low 63 bits of the global word
at `0x6500090` (through relocation slot `0x64dfe90`). If nonzero, it calls
`0x5c9f140` via `0x64e06b0`; that predicate returns whether the 64-bit TLS
word at `fs:-0x460` is zero. Inverting its low-byte result records whether
this thread was already panicking. A global high bit alone takes the zero
path; a global nonzero count alone does not prove this thread is panicking.

If +4 is zero, the notifier stores +5 = 1, increments the DWORD at +8,
and calls imported `syscall` with `(202, pointer+8, 0x81, 0x7fffffff)`.
These Linux x86-64 arguments describe a private futex wake-all request.
The return value is ignored; there is no retry or completion-byte early exit.
Next, if this guard did not enter while panicking but a fresh global/TLS
sample now indicates panic, +4 is set to 1. The notifier atomically exchanges
lock +0 with zero. Only old lock word 2 tail-calls `syscall` with
`(202, pointer, 0x81, 1)`, a separate private futex wake-one request.
No successful kernel wake or scheduling outcome is asserted.

If +4 was nonzero, the notifier builds `{pointer, entry_panicking_byte}`
on its stack and calls the error helper with the 43-byte message
`called Result::unwrap() on an Err value` (original backticks retained in
binary). It does not set completion or increment the sequence on that path.
The LSDA maps error call `0x3716853` to landing `0x3716896`. That landing
passes the guard to `0x36ce7a0`, then resumes unwinding through `0x63f0a50`.
The guard cleanup performs the same conditional poison store, zero exchange,
and old-word-2 wake-one. It does not perform completion notification.
The exceptional cleanup call has its own landing/termination edge, retained
in observations. Personality/action selection and failure-helper semantics
remain unresolved; LSDA tables alone do not prove runtime catch behavior.

## Replay and independent model

From repository root:

```sh
python3 -B research/work-items/RE-004-i3913-fees-ownership-latch-notify/replay.py
(cd research/work-items/RE-004-i3913-fees-ownership-latch-notify && sha256sum -c MANIFEST.sha256)
```

Replay is offline and static for the target. It authenticates the entire ELF,
checks FDE bounds, full decode, CFG edges, 64 typed instruction facts, ten RIP
xrefs, relocated call targets, source Location and poison-call LSDA landing.
Eleven altered instruction-byte controls reject changed widths, offsets,
constants or TLS tests. Three altered stored-record controls reject a changed
extent, syscall identity and omitted edge. `selected.tsv` retains only the
64 selected original instructions; `observations.json` retains body hashes,
all call/branch edges in the four FDEs, relocations and the notifier LSDA.

`latch_model.rs` is independently authored MIT Rust without dependencies.
Four deterministic tests cover ordered completion/release requests, sequence
wraparound, lock-word boundaries, high-bit/global/TLS combinations, poison
error preservation and repeated notification. The model takes acquisition
outcomes, post-acquisition lock words and panic samples as inputs; it does
not implement a mutex, syscall, unwind runtime or memory reclamation.
The replay builds/runs only this model in a temporary directory under ignored
`work/`, deletes it afterwards, and does not modify tracked files.
These are instruction-grounded decision tests, not execution of captured
instructions or runtime differential tests. No raw/normalized compiled-byte
comparison, two-build identity or full helper/data closure is measured.
Normalization masks are empty.

## Verification and remaining gaps

`make doctor verify`, `make reproduce`, and final `make verify` passed.
Final verification checked 9,657 packet manifests / 70,577 entries (one
grandfathered row); its log is `work/fees27/final-verify.log`. Baseline logs are under
`work/fees27/{doctor-verify,reproduce}.log`. Full suite/catalogue remains
coordinator-owned. Focused replay output is preserved in `offline.log`.
Tools: Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42,
rustc 1.95.0 (59807616e 2026-04-14), `--edition=2021 --test` (one build).

Still open: the slow mutex acquisition body, OS wake effects, failure helpers,
full LSDA personality/action semantics, lifetime of the supplied latch pointer,
and cross-thread ordering/termination. Next bounded question: connect the
alternate registry completion at `0x37171f2 -> 0x5bc0de0` to its waiter state
and refcount ownership without conflating it with this mutex/condvar latch.
