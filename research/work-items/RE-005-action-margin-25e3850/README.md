# RE-005 #3912 · Compact leverage and isolated margin writers

Action-wire, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Which fields distinguish these two almost identical writers?

## Observations

The [dispatcher census](../RE-005-i3912-action-enum-calls/operands.tsv)
locates both in the compact JSON dispatcher at 0x2bd0ef0.
[census.py](census.py) checks the eight-byte payload adjustment, the
four string references and lengths, and the call destination against
the ELF. It separately recovers the names and callee from each compiled
wrapper. Offsets below are relative to the individual callee.

| Property | UpdateUserLeverage | UpdateIsolatedMargin |
| --- | --- | --- |
| Wire name | updateLeverage | updateIsolatedMargin |
| Call site | 0x2bd2bca | 0x2bd14d2 |
| FDE | 0xd2bdd4 | 0xd2bef4 |
| ELF range | [0x25e3850, 0x25e3af7) | [0x25e4fe0, 0x25e5289) |
| Asset address at +98 | payload +4 | payload +8 |
| Flag address at +141 | isCross at +8 | isBuy at +12 |
| Load at +175 | leverage, dword at +0 | ntli, qword at +0 |
| Integer conversion | +344 to 0x25fb8f0 | +346 to 0x25fb780 |
| Raw equal bytes | 616 / 679 | 618 / 681 |
| Equal outside relocations | 611 / 611 | 613 / 613 |

Both pass three fields to 0x26101a0 at +37. At +117 they call
0x25a0dc0 for asset. The result test at +122 can bypass the remaining
fields. After the second entry at +160 via 0x259ef80, +165 checks
the compound tag on the stack. The final key uses 0x25bf330. The
integer bytes go through the memcpy slot at 0x64df508. Each FDE has
six reserve calls to 0x231e050.

## Reconstruction and controls

[driver.rs](driver.rs) uses the repository's NonZeroU32 and i64 payload
model. The loads and converters support the widths. The node's private
types, nonzero invariant and exact method boundaries remain inferred.
[fields.rs](fields.rs) extends the [borrowed compact serializer](../RE-005-action-compact-25e68b0/)
with an outlined itoa conversion for the final field. Inlining only
that conversion produces 995 and 1,046 bytes. The checker rejects
substituting the common-length prefix of the other writer. It flips
one bit per byte, checks every changed relocation destination, rejects
all fixed-byte changes and rejects truncation.

The [two object bodies](bodies.bin) and [records](census.json) give two
relocation-qualified extents and zero raw-equal bodies. Each mask covers
only four PC32, eleven PLT32 and two GOTPCREL operands, four bytes each
with addend -4. The checker resolves the references in both ELFs,
including the memcpy GLOB_DAT import. CIE and FDE instruction streams
and ranges agree after excluding CIE distance and start PC. Neither
writer has an LSDA. Saved replay permits different Rust symbol hash
suffixes while preserving sharing. A second checkout reversed the two
adjacent integer conversion helpers. Replay allows that order to vary
and omits the two resulting linked helper hashes. It checks the common
code and FDE bases, adjacency, object hashes, relocations, CFI and linked
fixed differences. Two fresh builds must agree exactly, including order.

The escape, syntax and signed conversion helpers agree outside their
relocations. The unsigned conversion has two fixed differences at +276
and +277. At +273 the node compares the offset against 10 and branches
above, while the build compares against 11 and branches above or equal.
Both reject unsigned offsets starting at 11. The header, asset, bool and
reserve bodies differ in length. Syntax unwind, deeper helper calls,
final data and relocation placement remain open. No vtable operand
was identified. No helper or component gate credit. The pretty writers
at 0x25e33a0 and 0x25e4820 remain separate targets.

## Replay

Run from the repository root on Linux x86-64 with Rust 1.95.0,
binutils 2.42, Python 3 and pyelftools 0.33. The probes and captured
ELF are never executed. [Offline output](offline.log) records both
builds using one locked dependency directory and the focused tests.

```sh
m=research/work-items/RE-005-action-margin-25e3850
export CARGO_TARGET_DIR="$PWD/work/margindeps"
bash "$m/build.sh" work/margina
bash "$m/build.sh" work/marginb
python3 -B "$m/census.py" --builds work/margina work/marginb
python3 -B "$m/census.py"
python3 -B -m unittest tests.test_action_wire_evm_pretty_115 tests.test_action_wire_enum_calls_115
(cd "$m" && sha256sum -c MANIFEST.sha256)
```

Add --write to the two-build command to regenerate the evidence.
Initial registration uses `python3 -B "$m/register.py"` and `make catalogue`.
