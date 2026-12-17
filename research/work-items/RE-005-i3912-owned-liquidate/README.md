# RE-005 #3912 · Owned Liquidate arm at 0x46db320

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6fd3fbc9c1. Can the earlier tagged-order-arms driver reproduce
the adjacent owned writer while retaining the two different variant calls?
Static analysis only.

## Observations

All addresses are ELF VAs, ends exclusive. Dispatcher 0x36b3f80, block
0x36b5b01, advances the payload pointer by eight and passes Action,
Liquidate, type and liquidate to the call at 0x36b5b66. FDE 0xef6598
covers 0x46db320..0x46db740. The borrowed serializer starts at the
exclusive end and is compared separately in tagged-order-arms.

The flag at writer +0x1b selects 0x84 for 1 or 0x94 for 0. At
0x46db3b0 and 0x46db432, payload +0x20 and +0x34 feed conversions via
GOT 0x64e4d08, with R_X86_64_RELATIVE addend 0x2eabb50. At 0x46db507
the comparison value is rbp minus two, or 0x8000000000000002. Equality
selects LiquidateRequest, Isolated and asset with calls at 0x46db537
and 0x46db56e. The other branch passes Cross and liquidator_to_assets
at 0x46db5cb and 0x46db5fe. Both call the same struct-variant writer
but choose different field writers. census.json contains the caller
bytes, literal addresses, raw differences, CIE and CFI, relocation
records and helper measurements.

## Inference and controls

build.sh combines the adjacent MIT tagged-order-arms enum with the
owned-gov Vec writer and includes NetChildVaultPositions as another
caller. The enum subset and reserve use are code generation hypotheses.
The driver uses the pinned repository LiquidateAction implementation,
including its inferred address and request types. Two independent
four-unit builds give identical comparison records and unlinked bytes.
At six units the arm shrinks to 1047 bytes. No partial credit for that
control.

One registered arm, zero raw-identical, one relocation-qualified, zero
unmatched. 960/1056 bytes match raw and 960/960 outside the 24 four-byte
PC32, PLT32 and GOTPCREL operands with addend -4. The linked arm also
qualifies. All unmasked single-byte flips and truncation fail. Each
mutated displacement survives masking but changes its destination.
The arm and the three matching helpers have equal CIE and FDE programs
after excluding CIE distance and initial PC, without LSDA. Both indirect
calls resolve via the same slot. No vtable calls observed.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, GNU nm 2.42, Cargo and rustc
1.95.0. Use fresh paths from repository root or reuse the verified
owned-gov dependency builds. Neither ELF runs.

```sh
g=research/work-items/RE-005-i3912-owned-gov
p=research/work-items/RE-005-i3912-owned-liquidate
for i in a b; do
    bash "$g/build.sh" work/gov9$i
    bash "$p/build.sh" work/liquid9$i work/gov9$i
done
python3 -B "$p/census.py" --builds work/liquid9a work/liquid9b
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Add --write to the build comparison to regenerate census.json and
bodies.bin. Use `python3 -B "$p/register.py"` then `make catalogue`.
Build summaries and controls are in offline.log.

## Gaps

0x41a7820 (236 bytes), 0x4128df0 (134) and 0x4128080 (375) match outside
their own relocations in object and linked form. Three mismatches remain,
compiled versus target. The hex formatter 0x2eabb50 is 558 versus 398,
write_str 0x41c6610 is 650 versus 532 and reserve 0x43bd910 is 127
versus 142. No helper is registered here. Transitive destinations,
full data and relocation placement, behavior and the component
denominator remain open. No gate change. Next test whether moving the
string and vector users to separate modules preserves the four-unit arm
while reproducing the longer reserve and shorter string writer.
