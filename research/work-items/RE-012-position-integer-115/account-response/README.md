# RE-012 #3921 numeric fields of the account response

Info API, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3a59f1671fd99b428f448cf3fdce4b5c475e4073. Independent MIT
account_response.rs adds all ten numeric fields between account_batch's
positions and timestamp given the resolved call outputs.

## Reproduce

From project root on Linux x86-64, versions and hashes in offline.log

    d=research/work-items/RE-012-position-integer-115/account-response
    python3 "$d/check.py" | cmp - "$d/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/account_response.rs "$d/driver.rs"

Uses grouped-flat/check.py for ELF records and rustc edition 2021 rlibs.
No Cargo or lock changes. Only synthetic Rust executes.

## Evidence

ELF VAs, readelf FDEs and RELATIVE entries, focused objdump bytes,
Capstone RIP references and raw data in offline.log. Code offset
VA minus 4096, constants at file offset equal to VA. Caller FDE
[0x2b91f90,0x2b92582). Slot 0x64e6d20 resolves to 0x3beb980.
The three calls with EDX/ECX (1,1), (0,1), (0,2) write at stack
+0x98, +0xb8 and +0x1c0. Call through 0x64e5078 resolves to
0x446bdd0 and saves its signed return in R12. The first two blocks
supply signed word 0, unsigned 2, unsigned 1 and signed 3 each.
Only word 1 of the third block is consumed here.

At 0x2b92148 spills prepare low halves for a post-collector transpose.
Output +24 is signed A0. Four pairs at +32..95 are A2/A3, A1/B0,
B2/B3 and B1/C1. Output +96 uses R12. CVTSI2SD handles signed
inputs. Unsigned A2/A1/B2 use interleaved exponent words, separate
bias subtraction and high plus low. B1/C1 combine the high subtraction
with the low bias before adding low halves. Both paths divide by
1000000. Rust uses ordinary unsigned casts and division. Python
reconstructs both SSE2 paths from the actual constants.

## Results and limits

1944/1944 per opt 0 and 3. Compared 19430 binary64 payloads per build,
positions and time on 648 empty trees and 1295 wrapped rings with one
retained row, plus one producer failure. Covers 832 single-bit probes,
87 replicated edges and 1024 deterministic random vectors. All seven
mutations diverged including 1012 differences for reciprocal multiply.
Assumes normal rounding, resolved helper results, stable snapshots and
account-batch limits. No native allocation, struct ABI, diagnostic or
cleanup equivalence. No machine identity, masks, placement or gate.
Next trace the three summary modes inside 0x3beb980 to replace
the externally supplied words with snapshot-derived inputs.
