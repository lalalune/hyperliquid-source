# RE-010 · #3912 · Signer recovery collector at 0x3713300

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `36b3d46a02b7259a1bdf4b5b92ee6f7ae7b8e680`.
Only the independent Rust harness and static analysis ran.

## Why did the previous body end 18 bytes early?

The [original experiment](../RE-010-node115-action-recovery-collector/README.md)
kept the chain reference in a register and formed the vault destination
inside the loop. Its 529-byte result and replay inputs remain available.
In [collector.rs](collector.rs) a separate module projects a 360-byte
record into the arguments of the recovery call. With eight codegen units
rustc inlines the projection, spills the chain reference and hoists the
vault destination as in the target. An intermediate build with two
separate expiry words reached 547 bytes with differences at +0x8f, +0x90,
+0x93, +0x97, +0x98 and +0x9b in the order of the expiry transfers.

The target forwards the first 16 bytes without interpreting them. A
single opaque u128 copy preserves the ordering. The input is packed to
eight-byte alignment and the context offsets are checked at runtime.
The test driver initializes both words and checks the value word only
when present. The original source type and compiler partition are unknown.

## Evidence

Change types: non-ui

Proof of change: The full rustc STT_FUNC for batch in the replayed rlib
covers the complete #115 FDE 0x3713300..0x3713523. [Raw object bytes](rebuilt.hex)
agree at 507/547 positions. All 507 bytes outside the ten four-byte
RELA displacements match. Applying the recorded bindings with addend −4
reproduces all 547 bytes. All 40 LSDA bytes match independently.
[records.json](records.json) preserves both table encodings, the ELF
bindings, object and body hashes, target bytes and raw differences.

| Field offsets | Kind | Linked destination |
| --- | --- | --- |
| 0xb4, 0x205 | PLT32 | 0x36c2050 recovery, 0x36dae30 release |
| 0x1be, 0x1c5 | PC32 | 0x79c49d assertion text, 0x6467920 location |
| 0x1d0 | GOTPCREL | 0x64df6b8 to 0x1680e80 |
| 0x1e1, 0x211 | PLT32 | 0x36d1860 initialized prefix cleanup |
| 0x1e9, 0x21f | GOTPCREL | 0x64df4c0 to 0x1680cab |
| 0x219 | PLT32 | 0x63f0a50 verified _Unwind_Resume PLT |

Test results: [verify.py](verify.py) reproduces the previous 542 static
cases and runs 537 Rust cases in each of two fresh builds. They cover
all 418 error tags, success, stop before capacity, full sink, prefilled
prefix and injected unwinds. The out-of-domain tag and four abort cases
remain static. Each one-bit target change at every byte, each shifted
binding, a truncation and the old body are rejected.

Runtime logs: [Offline replay](validation.txt). Linux x86-64 rustc 1.95.0,
LLVM 22.1.2, edition 2021, opt-level 3, overflow checks on, eight codegen
units, default local ThinLTO settings. The object comes from the same
rlib used by the test executable.

```sh
d=research/work-items/RE-010-i3912-recovery-collector-match
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The callback and error release are test boundaries. No new credit is
claimed for either helper, the previously matched prefix cleanup, the
error payload layout or the linked panic location. That location names
Rayon's consumer.rs at 126:9 in #115 and collector.rs in the rebuild.
This closes one extent mismatch. Component identity remains open.

## Unlinked registration after the Wave 1 withdrawal

RE-005 and RE-010, #3912. Linux x86-64 node #115 as identified above,
base `348714e4adc80a03aceacb0f676d9aa733e36415`. The
[withdrawal](../RE-005-node115-wire-low-wave1-withdrawal/README.md)
removed a placed comparison. This follow-up restores only the untouched
547-byte `batch` from the two clean Rust builds. The 529-byte mismatch is
retained as a prior candidate. The withdrawal and its negative controls
remain intact. No other withdrawn window is restored here.

The first audit found only five fields in the Wave 1 placement list. The
other three had already been set by the
[earlier experiment](../RE-010-i3912-action-wire-remaining-relocations/README.md).
Comparing the three full bodies in sequence accounts for every change.

| Stage | Newly filled field offsets, decimal | Raw agreement |
| --- | --- | ---: |
| Rust object | None | 507/547 |
| Earlier placement | 489, 537, 543 | 519/547 |
| Wave 1 | 180, 464, 481, 517, 529 | 539/547 |

Only the first row is registered. The ten four-byte RELA operands are
zero there. The replay separately checks the two panic slots against
relative relocations to 0x1680e80 and 0x1680cab and verifies the callee
extents. The [typed model](typed-expiry/README.md) agrees on all 507
fixed bytes and 40 exception-table bytes with its folding option. Its
ordinary optimization control still differs at eleven fixed positions.
All placement calculations remain diagnostic. This result gives no
credit for the callbacks, original source types or whole-module identity.

The [census check](../../../tests/test_first_party_byte_census_115.py)
previously expected the withdrawn 539-byte result. After correcting it,
the same test stopped at its blanket check for first-party matches. Two
existing RE-007 negative comparisons were absent from its expected
differences. It now verifies their source and target hashes, raw totals
and the exact 13 and 93 residual positions from the respective records.
Both remain unmatched. No risk records, masks or source bytes changed.

Test results and runtime logs are in [the recheck](unlinked.log).
Run both comparison scripts as documented above, then run
`python3 -B -m unittest -v tests/test_first_party_byte_census_115.py`.
Only independent Rust harnesses and static analysis ran.
