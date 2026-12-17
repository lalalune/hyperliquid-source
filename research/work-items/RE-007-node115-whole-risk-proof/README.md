# RE-007 #3916 • #115 spot outcome quote agreement

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Static analysis only.
The new candidate for risk is `0x3c049a0..0x3c049f6`, FDE at 0xe501e4,
86 bytes. The sole PLT32 field at +12 points at the independently registered
assets producer 0x46dfab0. The unplaced object agrees on 84 bytes, including
all 82 outside the relocation. Placing that call gives 86/86. No registration
or gate changes. The 214 producer bytes already belong to assets.

## Binary observations

The mapped inventory only bracketed this body. The earlier
[question check](../RE-007-node115-risk-question-outcome/README.md) reported
26 failed variants. Its 466-byte check and this 86-byte body share a producer
but differ in how errors escape. Here the executable evidence is as follows.

* The sole RELATIVE pointer to the candidate is 0x64e69e8. Scanning .text
  for FF15/FF25 references finds three calls, each at +0x1b6 in a different
  2541-byte action-wire UserOutcome FDE. From each FDE start the decoded
  lookup call via 0x64e69e0 (risk 0x3c068c0) feeds its successful pointer
  from stack +40 to RSI. R12 supplies RDX and stack +32 becomes the result.
  Either tag 1 reaches the same stores of 0x193 and 8. The successful
  branch loads the returned word from stack +40 into R8. The outer error
  loses the inner reason. These edges support a shared risk helper.
* The producer reads row words +24/+56. It indexes 344-byte records,
  requires exactly one index per side and reads word +8 of a 32-byte
  record. Its output has tags +0/+16, zero error bytes +1/+17 and payloads
  +8/+24. Both sides are computed before inspection. Out-of-range indexing
  has separate panic edges. RELATIVE pointers bind the two source locations
  to l1/src/spot_meta.rs and the GOT calls to registered foundation helpers.
* The candidate tests tag 1 left first, selecting the corresponding error
  byte by address. Two successes yield the shared u64 or error 15 if unequal.
  No arithmetic scaling is visible. Quote identifiers, names, typed fields
  and surrounding Rust layouts are inferred. The code does not identify a
  price unit or imply a change in spot balance.

## Compiler and proof boundaries

The Rust model uses an explicit tag byte for the consumer and a borrowed
error conversion. Ordinary Result pairs with borrowed propagation reproduced
the earlier cmp 0 / je instead of cmp 1 / jne. An explicit array gave
83 bytes with separate error loads. A tuple and final equality expression
preserve the shared load. The verifier checks both complete branch layouts
by byte comparison and verifies direct jump destinations are instructions.
It checks PC-relative FDE starts and sizes, the shared zR CIE, and both
rebuilt CFI streams modulo trailing DW_CFA_nop padding.

Two object builds isolate code generation. Static relocation mode gives the
direct consumer call. The producer build uses native Result pairs and default
PIC. Inactive payloads have no semantic value. Only the indicated symbol
from each build is compared. No single linked build is claimed. The producer
has 190/214 raw bytes equal. Its six four-byte PC32/GOTPCREL fields resolve
against known target placements, including two references to the same bounds
Location. The verifier checks target data separately. Local Rust source
locations differ. These are target-bound placements, not predictions of
whole-link addresses. Register-indirect users and transitive panic paths
remain unproved.

## Scope reconciliation

On the base the 812 mapped spans intersect 651 risk implementation windows,
13 risk dependency windows (9 rust-alloc and 4 vendored), 4 action-wire
and 2 dex-registry spans. Of 142 without aligned comparisons, five are
the unresolved 4059-byte mark-collection chain in offline.log. This candidate
addresses one of the other 137. The other 15 supplied leads also lack
aligned starts. Bracketing and source mentions alone cannot settle ownership
of the remaining bodies. Inlined work, outbound dependencies, placements
and indirect calls outside this chain remain open. The mapped set is not an
identity denominator.

## Evidence

Change types: non-ui

Test results: From repository root on Linux AMD64 run

```sh
p=research/work-items/RE-007-node115-whole-risk-proof
python3 -u "$p/verify.py" --scope
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: offline.log retains object bytes, raw differences, edges,
CFI, six Rust cases and four rejected corruptions (call displacement, first
tag immediate, mismatch code and caller error code). The controls operate
on copies after digest verification. Omit --scope for catalogue-independent
replay. The optional summary tracks the current checkout. No node execution.
