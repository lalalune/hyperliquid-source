# RE-010 #3919 · part-exchange-02 · abstraction kind JSON callers

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis. No captured execution. Base revision 0010df541247368a9c7a766b44da5b31c066b551.
The packet and crate are tested together in the single commit adding this file.
Use `git log -1 --diff-filter=A --format=%H -- research/work-items/RE-010-node115-part-exchange-02-proof/README.md` for that revision.

## Observations

The [caller census](../RE-015-abstraction-kind-callers-115/) identifies the four JSON
calls. The two object readers check the visitor error byte before scanning.
At 0x1debac4 the error edge goes to 0x1debb7f, bypassing delimiter reads.
The other edge compares cursor +0x28 with length +0x20. The load at 0x1debaea
uses the incremented index minus one. The unsigned bound and bit test at
0x1debaef..0x1debaf9 use mask 0x100002600 (9, 10, 13, 32).
Whitespace commits the increment and loops until end. A colon commits once
and returns the tag and reader. End and bad delimiter pass 3 and 6 respectively
to the error helper and store tag 7. Wrong delimiters remain unread at the
helper boundary. The second body has the same offsets. See [raw disassembly
and comparisons](offline.log) for both copies and the two unit reader calls.

## Coordinator candidates

Existing serde_json generic reader IDs have prefix `node115-serde-mono3-vendored-crates-`
and lowercase hex start without 0x. Replace comparisons only. No new extent.

| FDE start | call | visitor | prior | placed | size |
|---|---|---|---:|---:|---:|
| 1deba10 | 1debabf | 23c6720 | 382 | 385 | 385 |
| 1e21fc0 | 1e22089 | 23c6720 | 284 | 287 | 291 |
| 3f7f820 | 3f7f8cf | 3bdd5e0 | 381 | 385 | 385 |
| 3fbb170 | 3fbb239 | 3bdd5e0 | 283 | 287 | 291 |

Raw 1330 to 1344 of 1352 (+14), two exact after placement, zero normalized,
two partial. No masks. Both unit readers retain the zero data displacement at
+238..241 inclusive (LEA references 0x6424080 and 0x647f1b8). Data identity open.

## Inference and limits

[Verifier](verify.py) authenticates the [previous placement report](../RE-002-node115-serde-enum-reader-placements/),
[compiler archive](../RE-002-node115-serde-json-variant-link/) and
[placed visitors](../RE-010-i3919-exchange-remaining-relocations/).
It checks actual .eh_frame extents and caller CFG reachability from entry
(treat calls as falling through inside the extent, stop at terminal call).
Within this known family, trial-select the verified JSON visitor whose error
helper is closest to the reader's already placed fix_position. Apply only
R_X86_64_PLT32 S-4-P at the zero call field. No target displacement supplies
candidate bytes. Prior rejected destinations and corrupt candidates linked
to the other verified copy fail all four comparisons. This is retrospective
placement with known xrefs and inherited trial fields, no blind prediction.
No claim about full helper semantics, original type, compiler graph or ELF identity.

The independent Rust crate has one library unit, no external dependencies,
the prior adversarial integration tests and the new json_key tests. Unit tests
use the prior RE-015 visitor TSV. The new API accepts already decoded strings.
[Probe](probe.rs) tests all seven names plus a case mutation against every
next byte after space, with colon and trailing payload, plus whitespace EOF.
The Python model reads constants and checks branch destinations in each
object caller. It compares status and consumption for 2056 cases per copy.
This is a bounded interpretation, with name tags taken from RE-015. It excludes
string unescaping, error formatting, helper side effects and application dispatch.
The byte comparison uses archived generic Rust output separately from this API.
No gate changes.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7.
Eight Rust tests passed. See [test output](tests.log). Full suite deferred to integration.

Proof of change: the four former rejected visitor fields now agree and the crate
models the object delimiter transition including failure cursor behavior.

Runtime logs: [offline output](offline.log) and [Rust logs](tests.log). Replay at repository root.

```sh
p=research/work-items/RE-010-node115-part-exchange-02-proof
d=src/node115-abstraction-kind-decoder
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path $d/Cargo.toml --target-dir work/ex02
python3 $p/verify.py >work/ex02-replay.log
cmp $p/offline.log work/ex02-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
