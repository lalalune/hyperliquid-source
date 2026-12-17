# RE-009 #3910 checkpoint delegated cleanup

Storage, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5127890067b3fb6f3defb5689aee966bad783981. ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The default build in ../diagnostic-construct emitted
84, 108 and 66 bytes and called Option<Backtrace> drop. Changing only
the checkpoint binary to two codegen units in release ThinLTO produces
90, 114 and 72 bytes. Each checks the discriminant at +8 against 2
before calling LazyLock drop at 0x582ae20 on +16. See ../diagnostic-drop
for its separate panic and frame checks. Three selector errors reach
0x4ece230, then 0x4ece2a0. The constructor cleanup and table 0x649e478
slots 0 and 32 establish the three roles. The front drop skips the
String release, full object drop releases both String and 80-byte
allocation, and constructor cleanup only releases the String after
backtrace cleanup. Exceptional exits preserve the same distinctions.

Runtime logs: [offline.log](offline.log) gives source and target hex,
symbol roles, exact RELA masks, resolved references and per-FDE JSON.
Reuses the unchanged scan probe, anyhow 1.0.86 and the locked dependencies
from ../diagnostic-construct. No captured or probe execution.

Test results: PASS on two independent Rust 1.95.0 builds. From root
with cached dependencies run

    set -o pipefail
    q=research/work-items/RE-009-node115-checkpoint-scan-errors/delegated-cleanup
    bash "$q/replay.sh" | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Three normalized matches from three complete FUNC/FDE pairs, zero raw
and zero unmatched. All 220 bytes outside fourteen four-byte PLT32 and
GOTPCREL operands agree. All destinations checked against the target
graph. Three opcode changes fail comparison and fourteen redirected
operands pass masking but fail edge validation.

Controller candidates are 0x4e4e1f0, 0x4ecddc0 and 0x4ece1a0.
This establishes a reproducible compiler variant, without recovering
the original flags or predicting link placement. The three larger
inlined drops on the other selector remain open. No full gate claimed.
Next check the nested MessageError and ErrorImpl dispatch tables.
