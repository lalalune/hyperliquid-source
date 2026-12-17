# RE-004 #3913: resolve the fee classifier split/TLS dispatch frontier

- Component: fees, with Rayon/Crossbeam dependency calls. Worker 27.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Inspected source commit: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Observation: FDE bounds, instructions, static CFG edges, dynamic relocation
  destinations and source Locations. Inference: scheduler roles below; no
  recovered source names or exact dependency version asserted.
- Scope: resolve the opaque `0x3b91980` call in the classifier traversal and
  connect its local job path back to fee traversal. No credit-ledger changes,
  full scheduling/concurrency proof, target execution or gate request.

## Why this is new

`RE-004-node115-fee-point-classifier/CONTRACT.v3.md` explicitly leaves
`0x3b91980/TLS/scheduler` open. `RE-004-node115-fee-failure-selection` already
covers shared-bound updates and child selection, so those are context only.
The credit and ledger-map packets already cover the nearby credit helper
questions. The mapped inventory includes classifier `0x3876290` and adapter
`0x3ebfdb0`, but its E8-only attribution cannot resolve the TLS initializer,
memcpy slot or queued callback edge below. The seed catalogue is digest-bound
and explicitly has no inferred reference-address seeds. No old seed is used
as a function boundary. The new semantic result is the complete 168-byte
split dispatch decision and its concrete recursive/job edges, not a new
whole-component denominator or byte-identity credit.

## Dispatch contract observed in the complete FDE

`0x3b91980..0x3b91a28` is a 168-byte, 46-instruction FDE with five call sites.
The incoming `rdi` output pointer survives in `rbx`; incoming `rsi` is the
closure/context pointer. Every ordinary exit returns the original output
pointer in `rax`. Its static decision is:

| Condition | Destination and arguments |
| --- | --- |
| Initial `fs:[-0x488]` nonzero | `0x3b88a60(out, context, tls)`; initializer is bypassed |
| Initial TLS zero, initializer returns, reloaded TLS nonzero and `[tls+0x110] == registry` | Same `0x3b88a60(out, context, tls)` |
| Reloaded TLS nonzero, `[tls+0x110] != registry` | `0x3b90170(out, registry+0x80, tls, context)` |
| Reloaded TLS still zero | Copy exactly `0xc8` context bytes; `0x3f143a0(out, 0x6474550, &stack_pair)` |

Here `registry = *initializer_result`, not the initializer return itself.
The initializer call at `0x3b919aa` uses RIP slot `0x64e4e70`, whose
`R_X86_64_RELATIVE` addend is `0x5bbc210`. The second TLS load is real and
necessary: a zero initial TLS value does **not** imply the fourth row.
The copy call at `0x3b919f7` resolves through `0x64df508`, a dynamic
`R_X86_64_GLOB_DAT` relocation naming `memcpy`. The stack pair is
`{ registry+0x80, context[0..0xc8] }`. The callback/data pointer passed in
`rsi` is `0x6474550`; its first word relocates to `0x3ced370`.
`0x3f143b6` calls `[rsi]` with `edi=0`. No assumption that these helpers
return normally is promoted into a proof that they do.

## Local job edge and parameter separation

In `0x3b88a60..0x3b88f90`, `0x3b88b86` materializes callback
`0x371fb10`. The next stores install that function and `rsp+0x48` as a
16-byte callback/context pair in the indexed array. This is an address-taken
edge, not an E8 call; the packet checks its decoded RIP operand.

The same FDE directly calls the fee adapter at `0x3b88c82` with `edx=0`.
The queued callback FDE `0x371fb10..0x371fdae` calls that adapter at
`0x371fbb8` with `edx=1`. Beforehand it reads the byte at context `+0x80`,
writes sentinel 2 there, and rejects old sentinel 2. These observations
establish distinct inline and callback entry paths. They do not establish
that any particular thread will execute the queued callback.

The adapter tests this `dl` at `0x3ebffa2` on the split path; its separate
search direction is loaded from closure `+0x38` into `r13d` at `0x3ebfdde`.
Thus the inline/callback Boolean must not be conflated with First/Last
selection. A further helper `0x35c6260..0x35c63ed` calls the same adapter
at `0x35c62f8`; its surrounding exception protocol remains open.
The adapter reaches the numeric classifier at `0x3ebfefa`, and recurses
through the dispatch frontier at `0x3ec0157`.

## Ownership evidence and cleanup boundary

Relocation-decoded panic Locations used by these FDEs name
`z_vendor/rayon-core/src/job.rs:230:32`,
`z_vendor/rayon-core/src/sleep/counters.rs:258:9`, and
`z_vendor/crossbeam-deque/src/deque.rs:64:33` / `407:29`.
These support a Rayon/Crossbeam scheduling role; source-path evidence does
not imply exact upstream identity or exclusive ownership of generic code.
The two alternate dispatch callees both publish callbacks via `0x5bbfe20`
and contain job-result/unwind logic; their full calls are retained, without
claiming those bodies or all scheduling semantics reconstructed.

As additional context, after existing child selection, adapter
`0x3ec01cc..0x3ec0209` copies the chosen 32-byte record, tests the discarded
record with a **dword** tag comparison against 2, skips cleanup for tag 2
or a zero word at `+8`, otherwise calls slot `0x64df4a0` with
`(rdi=[discard+0x10], rsi=[discard+8], edx=0)`. The slot resolves to
`0x635de30`. This is a release request, not a proof of allocator behavior;
the byte widths and arguments are preserved instead of assuming Rust ABI.

## Replay and validation

From repository root, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33;
GNU objdump 2.42 was used for initial reading. No target is executed,
loaded, linked, emulated or modified. `check.py` reads the ELF directly;
no generated index, network, Rust build or external service is needed.

```sh
python3 -B research/work-items/RE-004-i3913-fees-ownership-split-tls/check.py
(cd research/work-items/RE-004-i3913-fees-ownership-split-tls && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates only this packet. `observations.json` records seven
actual FDE ranges, unmasked body digests, 80 call sites, 122 direct CFG edges,
source Locations and relocations. All 4,697 bytes decode contiguously from
FDE entries; intra-FDE branch destinations must be instruction starts.
`selected.tsv` preserves compact original instruction bytes for the new
dispatch and ownership witnesses, rather than whole helper dumps.
Twenty-nine explicit instruction assertions and two RIP address assertions
bind the interpretation. Eight altered-record controls cover start/end
boundaries, body/target digest, relocation, omitted call/branch and owner
path. These test evidence consistency, not runtime behavior or termination.

`make doctor`, `make verify` and `make reproduce` passed; logs remain under
ignored `work/worker27-{doctor,verify,reproduce}.log`. Doctor reports Ghidra
unavailable; this packet uses the installed static tools. Baseline verification
reported 9,654 manifests / 70,560 entries and one grandfathered row.
Initial `git pull --ff-only origin main` failed with
`fatal: fetch-pack: invalid index-pack output`; bounded fetch attempts timed
out (exit 124). This packet does not claim the inspected commit is fresh
remote main. Full suite/catalogue validation remains coordinator-owned.

## Limits and next question

No independent Rust replacement, raw/normalized compiled comparison,
whole-fees identity or runtime equivalence is measured. Body hashes here
fingerprint observations only; no byte copying into an implementation occurs.
There is no complete transitive callee, relocation, allocator, TLS initializer,
exception or scheduling closure. The seven FDEs include previously examined
adapter context and cannot be counted as seven newly reconstructed functions.
Next: trace the two published callbacks `0x3717010` and `0x371c310` through
their `0x35cac10` helper to establish alternate-path result construction and
its relationship to the local join, preserving panic and cancellation paths.
