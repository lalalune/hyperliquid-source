# RE-015 #3909 constants • long numeric chain payloads

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 29b2e3631a0b12c0d4db09858f8ba55e128ab0b0.

## Reproduce

At repository root with rustc 1.95.0, cached MIT zmij 1.0.23, Python
3.12.3 and Capstone 5.0.7 run

    d=research/work-items/RE-015-chain-codec-115/json-payload-long
    bash "$d/check.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

This runs the sibling json-payload-finite checks against the current
source before testing longer inputs. See offline.log for input hashes,
two-build SHA, complete selected FDE bytes, ELF VA disassembly,
relocations, target data, fixtures and raw counts. Only local builds run.

## Evidence

At 0x1d7646d and 0x3ef252d the overflowing digit has not advanced
the cursor. Slot 0x64e1340 resolves to [0x5c51b90,0x5c51d67).
The paired loop updates reader +40 for each consumed digit and counts
discarded integer places in the scale passed in r8d. A dot calls
[0x5c50e60,0x5c5111a), which retries accumulation into the retained
prefix. A fractional digit may still fit when the discarded integer
digit was 6..9 and the prefix equals floor(u64::MAX / 10).

Fraction overflow adds only the accepted fractional adjustment at
0x5c51084. The jump at 0x5c510a4 shares slot 0x64e1338 with calls
at 0x1d76185 and 0x3ef23d5. [0x5c52460,0x5c525b3) advances over
remaining digits without changing scale or significand. Both paths
can reach [0x5c515f0,0x5c51878) for exponent handling. A missing
fraction uses 0x5c50df0 for peek position before any range check.

## Implementation and comparison

The MIT chain-name codec previously returned None on checked decimal
overflow. It now projects the original unit error cursor and diagnostic
or syntax failure. An independent decimal string cutoff uses the target
threshold and table plus the sibling formatter oracle. For example
18446744073709553669 scales to 1.8446744073709552e+19. Direct binary64
conversion rounds to 1.8446744073709556e+19 and fails this control.

Results cover both sign paths, integer and fractional overflow, odd and
even tails, exponent cancellation, EOF, invalid bytes and range errors.
The two site projections share the syntax fixtures. Finite tuples are
counted per site. See log for category counts and fixture SHA-256.

68420 finite and 11690 syntax tuples matched, nine mutations rejected.
The sibling tests also passed (21 Rust tests, fmt, Clippy and prior
numeric probes). make verify passed on the base. make catalogue-check
failed at Makefile:32 with "Stale catalogue: README.md; run make catalogue".
git diff --exit-code HEAD -- README.md passed. Shared files untouched.

No new compiled match, placement, dependency credit or gate requested.
Extreme i32 digit counter traps, invalid UTF-8, allocation, unwinding
and full caller identity remain open. Next trace the malformed UTF-8
exit from the quoted chain reader and distinguish it from unknown names.
