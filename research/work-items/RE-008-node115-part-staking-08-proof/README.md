# RE-008 #3928 · ValidatorL1VoteTracker map guards on #115

Staking worker part-staking-08. Which caller slots implement each selector
result, and which data and helper destinations explain the registered
MessagePack readers' raw differences?

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference checkout 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db.
All addresses are unrebased ELF VAs. Only this packet changes. Its verifier,
raw offline log, report and relative manifest carry no registry or gate edits.

## Observations

The three staking rows alt-state-type-1b8fc60, -30bf1b0 and -4985220
share an 8,184-byte compiler body at offset 65516 in
RE-008-alt-state-type-decoders/bodies.bin. The verifier rechecks the
census hashes and all raw differences against recorded ELF relocation
spans, then reads PC-relative start and size from .eh_frame using the FDE
index. Capstone decodes from each entry through the exact end. No new
compilation or operand rewriting occurs.

The existing RE-011-alt-wire-fields linked selectors match all 268 bytes
each. Their two calls per reader at +0x93b and +0xa52 feed the same
+0x4ad dispatch. The first path tests tag 9 and moves the byte at
rsp+0x69 to rsp+0x41. The second supplies rsp+0x40 directly. After the
common tag check, the byte at +0x41 indexes five signed dwords. The
earlier RE-001-node115-reader-variant-rodata table layout and compiler
PC32 addend difference predict the base from the separate +171 LEA.

| Index and key | Local entry | Branch to duplicate path | At map exhaustion |
|---|---|---|---|
| 0 prune_bucket_guard | +0x4d1 | r15 nonzero | zero reaches missing field |
| 1 at2 | +0x5e6 | stack +0x20 differs from 0x8000000000000001 | equality stores qwords 0,8,0,0 at +0xc0 and continues |
| 2 active | +0x53c | byte +0xb0 differs from 2 | 2 reaches missing field |
| 3 hc | +0x598 | qword +0x168 equals 1 | low bit clear reaches missing field |
| 4 Ignore | +0x516 | passes edx=1 to a call | success returns to loop decrement |

For example, first caller +0x4d1 branches on nonzero to 0x1b918ab.
After six moves the name load at 0x1b918c8 precedes a length of 18.
The alternative path at exhaustion branches on zero to 0x1b90916.
Both loads are predicted at 0x5caf54. The shared source supplies key
order. There are eight matching concatenations in .rodata, so a string
search alone is ambiguous. Three independent description references per
caller select one of five R_X86_64_RELATIVE slots with the correct
description and length. Subtracting 29 bytes from the description
predicts the name run. Each branch checks its own name pointer and length.

Each of seven paths also uses a unique length-prefixed duplicate or
missing format string and two functions predicted from the separate
ActionTracker reader's duplicate formatting sequence. The peers, helper
FDE starts, table and string VAs and decimal relocation offsets are in
offline.log. The 19-byte and 154-byte functions are inferred to format
the argument and build the diagnostic respectively. The at2 stores agree
with the existing votes.rs default annotation. This gives a caller-side
test of that model and distinguishes it from ignoring duplicate at2.

## Comparison and limits

Per copy the verifier predicts 31 of 129 four-byte operands, comprising
two selector calls, one table reference and seven groups of four
(name, formatter, template, report). It checks destinations and signed
displacements without modifying either input. Of 1,480 differing bytes,
355 fall in these verified fields and 1,125 remain outside them.
These are placement candidates within existing windows, overlapping
prior selector xrefs and table evidence. No new matched extent or
raw identity is claimed. Description and first-table references serve
as anchors and receive no credit. The next step is independent placement
of the value readers. The check excludes JSON, helper semantics, full
unwind behavior and any conclusion about live validator membership.

## Offline replay

Python 3.12.3, Capstone 5.0.7 x86-64 detail mode and pyelftools 0.32.
From repository root with the existing work/index/node-115-fde.tsv run

```sh
p=research/work-items/RE-008-node115-part-staking-08-proof
python3 "$p/verify.py" > work/replay08.log
cmp "$p/offline.log" work/replay08.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The controls exchange two real table entries and change at2 to at3
in isolated data copies after authentication. Each must fail its own
binding check on every reader. No target execution. Before edits,
`make doctor` passed and `make verify` authenticated #115 then exited 2
at `verify_packets: Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`.
That unrelated failure remains outside this packet.
