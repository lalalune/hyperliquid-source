# RE-012 #3927 · Queue timeout drop and its unwind continuation

Node-runtime Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8a0a0c102f1191c6a410db950dfa8acdf7beb8c4. Change types: non-ui.

## Evidence

Proof of change: [pending connect](../pending-connect/) followed
0x2cc5316 into socket cleanup. This packet reconstructs the ordering
around it and compares the complete enclosing destructor, including
landing pads. Independent MIT outer.rs uses standard Rust drop glue.
It is a standalone compiler input without Cargo dependencies.

Runtime logs: offline.log records versions, disassembly (text VA minus
4096), FDEs, GOT resolutions, relocatable sections, negative builds,
placed output and fixture traces. In the queue caller, 0x2c870bb first
drops the inner operation at +0x70 via 0x2ca4090. The state 3 tail
jump to 0x2caaf60 is the previously established connect path.
The outer driver discriminant at +0 selects the finalizer of the
counted handle at +8. Only decrement to zero calls it. The timer
at +16 then reaches 0x2ca0790. If inner cleanup unwinds, 0x2c87119
instead calls 0x2c8b730 on the base address. Both driver unwind
paths still drop the timer. The model uses a 96-byte opaque timer
field to reach +0x70 and represents only the start of the inner
operation. No claim about full state layout or Rust memory ordering.

## Compiler comparison and controller handoff

Test results: two identical builds of both sections and relocation
records. Direct external helper calls produce 127 and 98 bytes
(extent failures). Local non-inlined helper boundaries produce 124
and 96. Before placement 93/124 and 74/96 bytes agree. check.py
applies only the emitted PC-relative ELF relocations using the listed
helper entry points, PLT and GOT slots. No target bytes enter the
candidate buffer. No normalization, padding or truncation. After
placement 124/124 and 96/96 agree. Eight instruction mutations,
220 single-byte mutations and 15 wrong addends rejected.

* Propose Queue.hex offset 0, 124 bytes, [0x2c870b0,0x2c8712c),
  queue timeout drop glue, node-runtime context, rust-core dependency
  attribution. No overlap found in base registry. results.json contains
  exact source and body hashes and the nine relocation bindings.
* Deadline.hex offset 0, 96 bytes, [0x2c8b730,0x2c8b790) independently
  confirms the already registered Tokio Sleep cancellation helper.
  Do not register twice. The two hex files are placed compiler output.

Twenty cases per debug and optimized test build exercise both variants,
three counts and normal or single-panic cleanup. I is inner, A/B last
driver release and T timer. Faults 1, 2 and 3 inject inner, timer and
last-owner panic respectively. Fourteen panics caught per build.
Synthetic callbacks only. Captured binaries never linked or run.

## Replay from repository root

~~~sh
set -eo pipefail
p=research/work-items/RE-012-node115-peer-response-queue/queue-timeout-drop
tmp=$(mktemp -d)
python3 -B "$p/check.py" "$tmp" | sed 's/ *$//' | diff - "$p/offline.log"
for x in results.json Queue.hex Deadline.hex; do cmp "$p/$x" "$tmp/$x"; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Matching direct call destinations assumes the observed helper placements.
The external declarations and local helper boundaries do not supply their
implementations. No LSDA, whole binary, runtime or gate claim. Next compare
the inner 0x2ca4090 dispatcher, including receive cancellation at 0x2ca40d0.
