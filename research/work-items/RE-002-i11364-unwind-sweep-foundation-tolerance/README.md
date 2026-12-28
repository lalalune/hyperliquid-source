# RE-001 #3906 and RE-002 #11364 · Line count and tolerance-file dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e47790fa776. Addresses below are ELF virtual addresses before
ASLR. Can the line-count check be compiled with the real Rust counter,
file reader and command reader in the same build? How does the result
control the tolerance-file access?

## Observed edges

[Call bytes, operands and branches](placements.json) and [object records](records.json)
preserve the four bodies, field lists, compiler symbols, locations, two
negative controls and unwind records. All three calls inside the set
have a compiler relocation naming the corresponding rebuilt body.

| Caller instruction | Slot | Callee | Bytes | Fields |
| --- | --- | --- | ---: | ---: |
| 0x2c7da78 | 0x64e1218 | 0x1563bc0 check | 336 | 18 |
| 0x1563bf0 | 0x64e0958 | 0x1500e50 line count | 1,083 | 20 |
| 0x1563c4d | 0x64e09d8 | 0x1502320 file read | 252 | 9 |
| 0x1500f1a | 0x64e0960 | 0x1536720 command output | 737 | 28 |

After the counter returns, `48 83 f8 01 75 0d` at 0x1563bf6 branches
to 0x1563c09 for a tag other than 1. Tag 1 loads the error's table,
calls through it and jumps to 0x1563ca6. On success the checker constructs
the suffix from 0x4388e5 and invokes the file reader. No test of the
numeric count precedes this call. Thus an empty file with a successful
zero count still reaches the tolerance read. The text success path
calls 0x150caf0 at 0x1563c79. The six references to the argument cache
in the checker and counter name the same object. Four select its state
at +24 via an addend of 20, the other two use -4.

## Reproduction

[build.sh](build.sh) combines the [watcher's check and file reader](../RE-009-node115-abci-line-count-watch/)
with the [counter](../RE-009-i3910-storage-dec24-file-line-count/) and
[filtered shell renderer](../RE-009-i3910-archive-dir32/). It uses the
counter's argument cache, retains caller tracking and uses the earlier
timestamp stand-in from the counter harness. Only the selected functions
are compared. Both clean builds use Rust 1.95.0, optimized x86-64 Linux
ThinLTO, overflow checks, v0 names and 256 root codegen units. Varying
the base units while preserving the same source gives three outcomes.

* Four units reproduce all four function bodies and all six unwind
  fields per function. The [old watcher build](../RE-001-i11364-w12n13-watch-unwind/)
  used an opaque count. The [separate line-count comparison](../RE-009-i3910-storage-dec24-file-line-count-unwind/)
  did not bind the watcher to the counter within that build.
* With three units the checker is 329 bytes. The second caller-location
  load is absent and the file-reader relocation moves from +143 to +136.
  The range, call-frame instructions and LSDA differ.
* With five units the file reader reproduces the same bytes but has
  four additional trailing CFI zeros. No control receives credit.

[Replay](replay.py) uses Capstone 5.0.7 in detailed x86-64 mode,
decoding from FDE starts. It checks prior raw-body hashes, relocation
types, offsets and addends. For each signed rel32 it uses the earlier
binding and checks the resulting decoded destination. The command
reader uses the [read-helper comparison](../RE-002-i11364-unwind-sweep-foundation-read-helpers/).
All 2,408 placed bytes and all 75 fields are checked. No final byte or
CFI masks. Only the checker and counter enter [results.tsv](results.tsv).
The registry already contained the other two. No change to code windows
or Foundation gates.

## Remaining differences

The node locations at 0x63fe4b0 and 0x63fe4c8 point to
`base/src/u.rs` at 388:11 and 391:29. The probe's location objects name
`arch/base/lib.rs` at 13:17 and 14:11. Their pointers are placed, but
their payloads differ. The quoting callee at the counter's +135 field
is 923 bytes in this build against 469 at 0x15b0450 in the node.
The prior archive comparison found a matching helper in a different
configuration. Next compare the generated-name dependency and the
quoting helper together. These results do not identify the original
module structure or provide a complete link or runtime comparison.

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) records the tested revisions,
compiler, commands, comparisons, focused suite reruns and verification limits.

Proof of change: The check reaches the rebuilt counter and file reader
and the counter reaches the rebuilt command reader. [Corruption tests](../../../tests/test_foundation_tolerance_frames_115.py)
change the following branch, callee symbols, slots, cache identity,
relocation addend, location data and negative records.

Runtime logs: [Static checks](offline.log). No node, generated executable,
shell command from the modeled code or watcher ran.
