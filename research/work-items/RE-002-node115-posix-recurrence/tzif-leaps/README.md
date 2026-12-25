# RE-001 #3906 Foundation | TZif leap histories

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e5daf0f266a857a4ba116149c3ee3456c35e2284 rejected every nonempty leap table.
The independent Rust in src/node115-base/src/posix_recurrence.rs adds
leap_history and fallible at_unix while preserving the leap-free API.
No dependency or Cargo.lock change.

## Reproduce

From repository root with work/ present

    python3 -B research/work-items/RE-002-node115-posix-recurrence/tzif-leaps/check.py
    python3 -B research/work-items/RE-002-node115-posix-recurrence/tzif-explicit-utc/check.py
    cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml --test posix_recurrence

## Evidence

Change types: non-ui
Proof of change: ELF VAs 0x161ec4d and 0x161ecd8 decode big-endian leap records before the constructor call at 0x161efa2. The first timestamp must be nonnegative and correction magnitude one. The pair checks at 0x1626f4f..0x1626fac saturate differences and require at least 2419199 seconds and one unit of correction change. Rust abs_diff yields the same unit predicate even on extreme signed inputs. With transitions, 0x16268d0 compares the adjusted time, then 0x16268d9 adds the signed replacement total to the original RDX and branches on overflow. Without transitions 0x16268a9 skips conversion. The focused regression exercises both paths and an intermediate overflow before a cancelling correction.
Runtime logs: offline.log contains tool versions, original bytes, full FDE bounds, registered vendor comparisons with raw differences and relocation masks, operand controls and Chrono 0.4.38 source identities. tests.log records the Rust tests.
Test results: Both rustc optimization levels agreed on 7032 rejected and 1160 accepted synthetic files, 79440 offset queries including 707 failures. Both widths, signed extremes, spacing boundaries and every eight-step correction direction sequence were tested. All 30 instruction mutations failed. The prior explicit history replay agreed on 25858 files and 52146 queries per build. Eleven focused tests passed.

## Limits

Vendor comparisons use the sibling transition-text harness. No captured
execution, independent byte identity, helper closure, error ABI, new
registration or gate claim. Next check the inverse leap conversion and
last-type consistency required for POSIX footer rules.
