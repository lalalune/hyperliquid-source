# RE-008 #3926 · Do compact error tags 40 and 41 append the same decimal representation?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. ELF VAs, exclusive ends.

## Before

[Registered attempt](../RE-008-i3926-mempool-event-reports/) 10,330 bytes,
[later probe](../RE-008-node115-error-ip/) 10,440, target 10,646.
Both remain unmatched. The latter collapsed formatting and copying into
`number@8` and followed conditional fall-throughs. The first nine lines of
[offline.log](offline.log) preserve baseline excerpts with full input log
hashes. The rest records the new comparison and selected complete listings.

## Observations

The FDE at 0xd2d4d0 covers 0x25fbb90..0x25fe526. The byte dispatch uses
signed offsets from 0x5f0c44. Both tags read a qword at input +8.

| Tag | Entry | Formatter call and destination | Digit reserve and rejoin | Brace |
|---|---|---|---|---|
| 40 MissingValidatorSetRound | 0x25fc3a0 | 0x25fc429 → 0x2e06970 | 0x25fda3d → 0x25fc449 | shared slice at 0x25fd1e5 |
| 41 BlockTooManyTxs | 0x25fc814 | 0x25fc89d → 0x25fba40 | 0x25fde2e → 0x25fc8c0 | inline at 0x25fc8ea |

The two 322-byte formatter FDEs agree through the first return on
287/296 raw bytes and 284/284 excluding only four-byte RIP displacements
at decimal offsets 37, 232 and 262. All three loads per function reach
the same 00 through 99 pairs at distinct addresses 0x616eed and 0x5f1383.
This compares two target paths. The 26 trailing bytes per helper include
different panic locations and are excluded from that measure.

Each digit reserve compares RDX against capacity minus length with unsigned
JA. Equal space goes directly to the nonzero test. On shortage the caller
saves RAX in R12 or RBX respectively, preserves digit count in RBX or R15,
calls 0x231e050, restores the scratch pointer and reloads vector length.
Both jump past the zero test to reload the destination pointer. Both copies
use GLOB_DAT memcpy at 0x64df508 and add the saved count to length.
Tag 40 passes one byte at 0x5f144b to 0x2317660, whose own reserve at
0x23176bc preserves the slice in R12 and rejoins at 0x2317682. Tag 41
checks capacity again and reserves one byte at 0x25fde69 on equality.
Both reach 0x25fd36b returning zero.

## Inference and controls

For M = 0x346dc5d63886594b, 10000 M = 2^75 + 432. Thus the error in
n M / 2^75 relative to n / 10000 is below 1/10000 for every u64,
too small to change the floor. The loop continues when the prior input
exceeds 99,999,999, exactly when another four digits can be removed.
The replay checks all 10,000 group splits. At most four groups precede
a one-to-four digit head, with zero producing one digit. Therefore both
return a nonempty 1..20 byte suffix of scratch, making both post-reserve
shortcuts valid under the normal vector and successful reserve contracts.
The numeric token is unsigned, unquoted and has no extra leading zeroes.

[decimal.rs](decimal.rs) independently models the arithmetic. Compile-time
checks compare against division by ten around every representable power
of ten, at u64::MAX and at the largest multiple of 10,000. Decrementing
M fails E0080 as recorded in [build.log](build.log). The replay also rejects
400 table-byte flips and 11 substitutions skipping the first rejoin instruction.
No target execution, Rust body equivalence, source type identity, allocation
failure, panic, unwind equivalence, registry or gate claim. Next question
is which inlining choices separate the shared Rust numeric tail into these
two different brace paths.

## Replay

From repo root with the pinned ELF, Python 3.12.14, Capstone 5.0.7 and
installed rustc 1.95.0 with x86_64-unknown-linux-gnu std. Tested on macOS.
The script leaves a small scratch directory in TMPDIR for inspection.

```sh
p=research/work-items/RE-008-i3926-115-25fbb90
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
sh "$p/check.sh"
```
