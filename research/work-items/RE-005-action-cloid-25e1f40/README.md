# RE-005 #3912 · Compact CancelByCloidAction at 0x25e1f40

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
`artifacts/node/115/hl-node`. Static analysis only. How can two
565-byte cancellation writers be distinguished?

## Observations

FDE 0xd2bb48 spans [0x25e1f40, 0x25e2175). The [dispatcher census](../RE-005-i3912-action-enum-calls/operands.tsv)
identifies the operand at 0x2bd0ef0 +3712. The call at 0x2bd1d6f
follows the eight-byte payload adjustment and references Action,
CancelByCloid, type and cancelByCloid. [census.py](census.py) checks
the names, lengths and destination in both the node and compiled
wrapper. The [other cancellation writer](../RE-005-action-cancel-25e56a0/)
has its own call at 0x2bd21ee.

Both read the byte at payload +24. The comparison at +17 and subtract
with borrow at +27 select one field for zero and two for nonzero.
Both call 0x26101a0 at +48, escape cancels via 0x25bf330 at +198
and pass the unchanged payload to a list writer at +268. A nonzero
result exits at +276 before the +278 flag test. A set flag reaches
the f entry at +305 via 0x259ef80.

| Evidence | CancelByCloid | Cancel |
| --- | --- | --- |
| Payload name length at +44 | 19 | 12 |
| List destination | 0x2544380 | 0x2525200 |
| Key operands for first item | +107 asset, +228 cloid | +108 a, +226 o |
| Key operands in loop | +602 asset, +719 cloid | +615 a, +733 o |
| Remaining byte decrement | 20 at +493 | 16 at +504 |

The last three rows use offsets from each list destination. The
checker reads both key references and their edx lengths. At +489 and
+863 in 0x2544380 the cursor advances by 20. The compiled list function
references asset and cloid and advances by 20 at +572. Substituting
the CancelByCloid object for the Cancel FDE fails only at +44 outside
relocations. Distinct name lengths, call operands and item layouts
rule out treating these writers as interchangeable. The separate
[533-byte comparison](../RE-005-i3912-cancel-by-cloid-writer/) concerns
a different dispatcher and receives no credit here.

## Reconstruction and limits

[driver.rs](driver.rs) adapts the MIT compact Cancel probe to the
repository's CancelByCloid element. The [build](build.sh) reuses the
borrowed compact JSON profile, keeps list iteration in the vector
helper and rejects raw-value callbacks on the named-field path. This
is a reconstruction choice. The exact private types and semantics
outside boolean inputs remain open. A direct-vector control expands
to 843 bytes, loads the two vector words at +269 and +273 and writes
the opening bracket at +298 in the payload writer.

The [object](bodies.bin) and [comparison](census.json) cover one
relocation-qualified FDE. Two builds agree. 516/565 bytes match raw
and 513/513 match outside three PC32, nine PLT32 and one GOTPCREL
operand. Each operand is four bytes with addend -4. Both linked images
are checked. CIE and FDE instruction streams and ranges agree after
excluding the CIE distance and start PC. No writer LSDA or vtable
operand was identified. Truncation fails. A bit flip in each byte
changes its resolved destination or breaks fixed-byte comparison.
Saved replay permits Rust symbol hash suffix changes while retaining
sharing. Two fresh builds must agree exactly.

The list helper is 1,173 bytes against 1,458. Header, flag and reserve
bodies differ in length. Escape and syntax agree outside relocations.
List and syntax unwind, deeper calls, data and final relocation placement
remain open. No helper or component gate credit.

## Replay

Linux x86-64, Rust 1.95.0, binutils 2.42, Python 3 and pyelftools 0.33.
Run from the repository root. The [offline log](offline.log) uses two
builds with one locked dependency directory. The probe and captured
node are never executed.

```sh
cl=research/work-items/RE-005-action-cloid-25e1f40
export CARGO_TARGET_DIR="$PWD/work/margindeps"
bash "$cl/build.sh" work/cloida
bash "$cl/build.sh" work/cloidb
python3 -B "$cl/census.py" --builds work/cloida work/cloidb
python3 -B "$cl/census.py"
python3 -B -m unittest tests.test_action_wire_evm_pretty_115 tests.test_action_wire_enum_calls_115
(cd "$cl" && sha256sum -c MANIFEST.sha256)
```

Add --write to the two-build command to refresh the evidence.
Initial registration uses `python3 -B "$cl/register.py"` and `make catalogue`.
