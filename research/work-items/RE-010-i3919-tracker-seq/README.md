# Paired tracker sequence readers in three exchange callers

RE-010 / #3919, Linux x86-64 node 115. The owners table leads to
exchange by caller. All six windows are vendored dependency code.
RE-006-twap-seq-1846b90 identifies the extra spot tracker edges.
This follows both reader families back into their common callers.

| Parent | Tracker call, helper, decoder | Vote call, helper, decoder |
| --- | --- | --- |
| 0x199ce60 | 0x199f25f, 0x18bb480, 0x1909810 | 0x19a07e3, 0x18bbd90, 0x1b8fc60 |
| 0x32caf70 | 0x32cd36f, 0x3043400, 0x3235f10 | 0x32ce8f3, 0x3041030, 0x30bf1b0 |
| 0x49da420 | 0x49dc81f, 0x488c0d0, 0x48d49d0 | 0x49ddda3, 0x488fa80, 0x4985220 |

Every site passes the result at rsp+0x1098 and sequence at rsp+0x50.
Each helper tests the remaining count at +8, decrements it before
calling any_inner with edx zero and increments the sentinel on empty
input. The high-bit immediate ends in 00 for the 162-byte reader
and 01 for the 153-byte reader. The sole call field starts at +43.

Swapping a vector and an equal-size two-variant carrier preserves both
function lengths and changes just +12 outside the call. The stand-ins
model result storage. Tracker labels come from the six registered
decoder destinations, whose implementations are outside this claim.

The offline Cargo setup follows RE-009-i3923-one-byte-f64. The probe
uses serde 1.0.228 and rmp-serde 1.3.0 with 17 codegen units. In temporary
copies it keeps next_element and any_inner out of line and inlines
the sequence seed method. These hints do not establish original flags.
Records omit temporary path-dependent symbol hash suffixes. Length,
offset and body digest distinguish the two specializations.

Six complete FDEs give 927/945 raw and 921/921 outside compiler fields.
The verifier checks every destination and 945 single-byte mutations.
Run from repository root with Rust 1.95.0, its Linux x86-64 target,
Python 3.11+, Capstone and indexed inputs.

    python3 research/work-items/RE-010-i3919-tracker-seq/verify.py
    PYTHONPATH=tests python3 -m unittest test_tracker_seq_115
