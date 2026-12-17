# RE-010 #3924 • Whole inner router control flow

Action-dispatch, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at e356ff0db5190fdf00b8e02d78245f3292947d81. Static comparison of
independent Rust in src/action-dispatch/src/dispatch.rs.

## Reproduce from repository root

Python 3, Capstone 5.0.7 and rustc 1.95.0 (59807616e). The reply-release
harness builds twice with edition 2021, opt-level 3 and overflow checks.
Only synthetic tests execute. No Cargo resolution or captured execution.

~~~sh
q=research/work-items/RE-010-node115-dispatch-switches/router-cfg
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/replay.py" > "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Earlier arm-calls stopped at the first call, with 20 unequal spans.
This checks both sides from entry through all 92 table destinations,
conditional edges, normal returns and LSDA cleanup edges. Parent verify.py
checks dispatch bindings and FDE boundaries. The unwind decoder checks the
two clock sites, elapsed, release and nested cleanup. Each graph row gives
the Rust offset path, target VA path, comparison rule and successor states
(Rust offset, target VA, pre-call tag, pending Rust and target AL values).
Counts in offline.log are state visits and can include a PC more than once.

| Target FDE, end exclusive | Rust instructions reached | Target instructions reached | Rust / target bytes |
|---|---|---|---|
| 0x2bdbaa0..0x2bdcb65 | 992/992 | 1010/1010 | 4173/4293 |
| 0x55f99b0..0x55faa79 | 995/995 | 1013/1013 | 4177/4297 |

The shared Rust comparison pairs with three target comparisons per router.
For example direct send 0x2bdbdcd takes inequality into the common copy,
withdrawal 0x2bdc3a2 has its own copy and the rest test at 0x2bdc8e6.
Follow unconditional jumps, pair JE/JNE by truth value and propagate
AL constants 14/15 to the reply byte store. Compare calls and RIP data
by emitted relocation and observed destination at each instruction,
recursion by entry, and other instructions by bytes except the explicit
frame, key and duration substitutions in stack(). No target bytes enter
the builds. Sixteen single-bit corruptions fail across the two images.

No aligned credit, registration or gate. This structural relation assumes
ordinary ABI liveness, valid inputs, opaque calls, equivalent stack slots
and nonreturning resume/panic. It does not prove stack noninterference,
callee semantics, unwind runtime or ELF identity. Exploratory folding of
the guarded Result after the conditional grew direct to 4434 bytes and
was dropped. Next validate displaced scratch objects against live ranges.
