# RE-010 #3919 Exchange source-row reserve deduction

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base/reference d68174a2056fe8862e72561d5501f022768a3225.
Independent MIT Rust in src/node115-modify-window-admission/row_balance.rs
SHA-256 d4b89a4208b13f942b76eec49becbfb6dd73cec76a45774c577e9db654ecc0d0.

## Reproduce

From repository root, Linux x86-64. Versions and original ELF VAs in
offline.log. Only the local Rust probe executes. No network inputs.

    p=research/work-items/RE-010-node115-modify-window-admission/transfer-row-reserve
    cargo test --locked --offline --manifest-path src/node115-modify-window-admission/Cargo.toml -q
    bash "$p/run.sh" >work/i39newrepeat
    cmp work/i39newrepeat "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: amount::available previously took the signed row
result as an external input. row_balance::source derives it from the
summary pair and optional entry. The probe passes successful results
through the original Exchange clamp. The earlier Risk packets
RE-007-node115-risk-ntl-value-readers and RE-007-i3916-net-value-mode
establish the reader and caller mode. Here we follow the predicate
through its indirect call and test its effect on amount selection.

Runtime logs: offline.log contains the caller slice and complete FDEs
[0x447c3b0,0x447c612) and [0x421a520,0x421a67b). At 0x5588a28,
slot 0x64e7178 selects the first body with mode 4 and option byte
from +0x509. EDX is cleared after return so DL does not affect the
amount. Only a signed positive RAX survives. In the reader the summary
slot resolves to 0x3beb980. The second word must fit signed 64 bits.
Subtract it from the first and report overflow via 0x4524e40.

At 0x447c453 slot 0x64e5ae8 resolves to the second body. Eight tests
compare the 16-byte prefix and zero-extended four-byte suffix. Equality
bypasses 0x47171f0 and its checked conversion even when a supplied
reserve would exceed i64::MAX. Otherwise a miss contributes zero.
A hit reads +0x48. The nonnegative signed input is finite after scaling
by binary64 1.01. Truncation with saturation covers the observed cap
at 2^63. Both deductions can overflow only toward i64::MIN. Reports
remain ordered even for an already saturated first difference.

## Implementation and comparison

Test results: eight crate tests passed. Two object builds and two
locked release probes matched. The new standalone predicate has 283/347
raw bytes equal, 283/283 outside the 16 four-byte R_X86_64_PC32 fields.
Only those displacements are masked. Each compiler vector matches its
decoded RIP destination, 256/256 bytes including zero padding. The
log retains both bodies, field offsets, addends and paired vectors.
One-bit data corruption rejected at every vector. Existing shared
registration node115-fp-w8-l1-shared-421a520 already covers this FDE.
No duplicate registration or identity credit requested.

The independent static model matched all 11360 cases for signed result,
clamped amount or conversion stop and callback trace. S denotes summary,
R lookup, A and B the two overflow reports. Includes all 1280 one-bit
neighbors of the eight addresses, missing entries, conversion failures,
signed extrema and values near 2^53 and the upper cap. Substituting exact
101/100 arithmetic changes 78 outputs.

## Limits

No full reader or caller byte claim. Summary internals, lookup state,
panic/unwind behavior, account roles and ledger writes remain open.
No acceptance gate requested. Next trace the summary at 0x3beb980
with the actual zero third argument and the row option byte.
