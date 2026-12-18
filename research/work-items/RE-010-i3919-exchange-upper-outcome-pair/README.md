# RE-010 · #3919 · Upper exchange question-settlement pair

Component: exchange. Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit: `dccc8807c1cfab97b50229a954572a49eedbb3db`.
Coordinates: ELF virtual addresses. Changed files: this evidence packet only.

## Bounded question and result

The upper-closure packet left two 3,658-byte callees as a next comparison:
`[0x55d46f0,0x55d553a)` and `[0x55d5540,0x55d638a)`.
Do they implement the same instruction structure, and does displacement
normalization hide different callees or data?

Both full .eh_frame FDEs decode to 810 instructions at identical relative
boundaries. Exactly 51 instructions differ in their encoded bytes. Fifty
resolve to identical addresses; the remaining call at offset `0xb07` selects
`0x55d4420` on the left and `0x55d4150` on the right. Every non-address byte
is identical. Internal branches land on identical relative instruction
boundaries. This is a target-to-target observation, **not a Rust reconstruction
or a byte-window comparison**. Both parents remain uncompared (7,316 bytes).
No new window, operand placement, denominator, or gate credit is claimed.

Following the differing call matters: the 706-byte helpers have 163
instructions each. Their calls at offsets `0xe9` and `0x127` reach different
settlement bodies (`0x5551d00` versus `0x5552cc0`), and the add at `0x265`
uses different state-field offsets (`0x16e8` versus `0xb78`). The comparator
retains these differences explicitly; they are not masked-twin equivalence.
This independently confirms the earlier helper finding in the context of
these still-unreconstructed callers.

## Evidence and attribution

[records.json](records.json) retains all differences, body hashes, external
reference sites and exact destinations. [disassembly.json](disassembly.json)
retains every decoded instruction and byte, including unchanged instructions.
Direct callees are checked against exact FDE starts. RIP references record
exact slots, R_X86_64_RELATIVE addends and resolved FDE ends, or data prefixes.
Internal branches are checked against decoded instruction boundaries.
The PLT reference is identified but its import binding is deliberately left
open here; the existing helper verifier checks its own source binding.
Data prefixes are not claims about literal extents or object shapes.
Register-indirect calls remain present in the disassembly; this packet does
not recover their complete dataflow or an indirect-call closure.

Two instruction-boundary-checked E8 caller sites are pinned:

| Caller FDE | Call site | Destination |
| --- | --- | --- |
| `0x55cfe90` | `0x55d1d07` | `0x55d5540` |
| `0x55d1ff0` | `0x55d3e67` | `0x55d46f0` |

Caller body hashes and their relocated `exchange/impl_outcome_deploy.rs`
Locations are rechecked against the upper-closure evidence. Thus the pair
has a direct exchange deployment-path connection, rather than only address
adjacency. The shared literal prefixes include `question settlement must
include`, `question settlement must have a`, and `invalid question settlement
frac`. Together with the settle-outcome calls, these support **question
settlement validation** as an inferred family name. Original source names,
types, exclusive component ownership and complete semantics remain unknown.

## Verification

The verifier authenticates the whole target digest before reading any body.
Controls then bypass that outer hash and redirect each external relative
reference of the right-hand body to a different valid FDE. This includes the
intentionally distinct settlement calls. All 60 redirects and four endpoint
opcode changes are rejected by the archived difference comparison. This is
not a claim to exhaustive corruption testing of either business function.

The existing independently authored MIT helper probe in
`RE-010-node115-exchange-settle-outcome/probe` is rebuilt on Rust 1.95.0,
`--offline --locked`, after removing both build directories. Both clean
builds agree, and each 706-byte helper reproduces 662/662 bytes outside its
11 bound operands. The helper verifier reruns its byte, operand, GOT and
source-symbol controls. These are **existing unclaimed reconstruction
controls**; no parent machine code is used as source and no helper comparison
credit is duplicated. The helper probe uses stand-ins for downstream calls,
so whole-helper closure is still incomplete.

Native analysis: Capstone 5.0.7, Python 3, repository ELF/FDE parsers;
GNU objdump 2.42 was used for initial focused inspection. No REA server is
connected and Ghidra is unavailable. No captured program was executed.

## Required evidence

Change types: non-ui

Proof of change: The previously unresolved paired-FDE question now has a
complete instruction comparison and a pinned distinction through the next
callee level. A single parent template is a justified reconstruction lead,
but its settlement callback and state context must stay distinct.

Test results: [offline.log](offline.log) records the successful packet replay
and clean helper builds. [checks.log](checks.log) records repository checks,
including baseline failures: `make verify` rejects the pre-existing metadata
packet `repository-test.log.gz` digest; `make catalogue-check` reports a stale
`docs/assets/research-progress.svg`. `make reproduce` passes. Overlap checks
before and after are clean. The full 3,399-file `make test` was stopped at
file 43; its partial output is retained, with no full-suite pass claimed.
The focused `test_exchange_three_bodies_115.py` suite passes.
The helper cargo test command succeeds but
contains **zero tests**; it supplies no behavior-test credit. The meaningful
checks here are the static comparator and corruption controls. No acceptance
gate is advanced.

Runtime logs: Offline static analysis and source-build logs only. No target
execution, public networking, chain actions or private fixtures.

```sh
python3 research/work-items/RE-010-i3919-exchange-upper-outcome-pair/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-010-node115-exchange-settle-outcome/probe/Cargo.toml --target-dir work/exchange115/pair/helper-tests
python3 tools/byte_window_overlaps.py
make verify test catalogue-check
make reproduce
```

## Remaining work

Reconstruct one question-settlement body from established semantics, then
instantiate its alternate settlement callback. Before any new comparison
credit, bind source RELAs independently, resolve the register-indirect
calls, and test the input-validation branches and cleanup behavior.
The 7,316 parent bytes, downstream settlement bodies, data/vtables, unwind
identity and full exchange denominator remain open. `identity=false` and
`total_function_windows=null` remain unchanged.
