# RE-005 #3912 · Address, User and CValidator at the same Rust call site shape

Action-wire, Linux x86-64 node #115. Static artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference f0ed5512ce with [sequence seeds](../RE-005-action-sequence-seeds-180f630/)
and [decoder peers](../RE-005-action-decoder-peers-2416260/).
ELF VAs, decimal offsets. No captured binary or harness execution.

## Evidence

Can the type at 0x180f630 +134 be identified despite conflicting peer
calls? Both 24-unit object alternatives reference an Address deserializer.
[objects.json](objects.json) records each definition, the relocation at
+35 to a 32-byte vtable, its ABS64 method at +24, the local Expected::fmt
definition and the symbol defining its literal in another unit. The first
three vtable words are 0, 0, 1. The formatter loads a method at +24 from
the formatter's own table and tail jumps with a pointer and length 20.

[Address comparison](address.py) tests every 114-byte FDE starting in
[0x1400000,0x2624460). The original Rust code matches 85 after masking
the compiler fields +35, +57, +79, +91 and +101. Each vtable's RELATIVE
addend points to a 25-byte formatter in this lane. Compare all 25 bytes
except the PC32 at +14, including the immediate length. Require the same
constant bytes as the compiled object. Exactly one candidate survives.
The search uses the compiled type from the prior RE-010 reconstruction
and the target's vtable data, excluding the caller displacement.

| Reader | Vtable | Method | Bytes addressed by method |
| --- | --- | --- | --- |
| 0x24257f0 | 0x642e618 | 0x2420880 | tuple struct Address at 0x4658cd |
| 0x241e100 | 0x642ec18 | 0x24204b0 | tuple struct CValidator at 0x7c83eb |
| 0x24a5980 | 0x6430710 | 0x24a7e30 | tuple struct User at 0x7c80ab |

## Implementation and comparison

[comparison.json](comparison.json) records every candidate and both
CIE/FDE comparisons for each of the selected reader and formatter.
Both reproduce after frame placement. Neither carries an LSDA.
The unmodified reader agrees at 96/114 bytes and the formatter at
21/25. Resolving the literal and vtable references gives 99/114 and
25/25. Reader fields +57, +79, +91 and +101 stay unresolved here.

Both object alternatives yield the same nine peer sites. Five select
Address, three User and one CValidator. The caller at 0x180f630 +134
selects the unique Address candidate, raising diagnostic agreement to
1,723/1,732 with +351, +465 and +871 open. SetUsdcEvmContract::Link
at 0x18725f0 +79 now agrees at 233/233 after placement. In contrast,
SetSubDeployerInput at 0x1841ce0 +196 selects User, although this
compiled caller references Address. Predicting Address there fails.
Substituting either other type at 0x180f630 also fails. Each placement
additionally rejects changes to byte zero and the predicted field.

## Reproduce

Use the [decoder links](../RE-005-action-decoder-links-186c130/) pinned
offline RE-010 builds with Rust 1.95.0, 24 units, ThinLTO, opt-level 3,
overflow checks and save-temps. From repository root run the following.
[offline.log](offline.log) includes the tool versions and raw disassembly.

~~~sh
p=research/work-items/RE-005-action-address-24257f0
for dir in work/dec13 work/check14; do
  python3 -B "$p/address.py" --objects "$dir/24"
done
python3 -B "$p/address.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
~~~

The placements are diagnostics only. The method already has a foundation
window and the reader has a dependency window. No registry, ownership
or gate changes. The type names identify error formatting, without
establishing accepted inputs. Next test a User field in SetSubDeployerInput
against its original compiled caller and the formatter at 0x24a7e30.
