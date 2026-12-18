# RE-005 #3912 · Compact CancelAction at 0x25e56a0

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
`artifacts/node/115/hl-node`. Static analysis only. Which condition
changes the field count and when does the writer pass the vector?

## Observations

FDE 0xd2bfc0 covers [0x25e56a0, 0x25e58d5). In the
[dispatcher census](../RE-005-i3912-action-enum-calls/operands.tsv)
the operand at 0x2bd0ef0 +4863 belongs to the call at 0x2bd21ee.
The caller advances the payload pointer by eight and references
Action, Cancel, type and cancel. The checker resolves those names
and lengths separately in the node and compiled wrapper.

| Offset from 0x25e56a0 | Observed behavior |
| --- | --- |
| +13 through +30 | Read the byte at payload +24. Subtract the carry of its unsigned comparison with 1 from 2. Thus zero selects one field and nonzero selects two. |
| +48, +101 | Call 0x26101a0 with CancelAction. After the error case, test bit zero of the returned compound tag. |
| +198, +268 | Escape cancels via 0x25bf330 and pass the compound serializer and unchanged payload pointer to 0x2525200. That helper reads the second and third words at +17 and +21. |
| +273, +278 | A nonzero list result goes to the epilogue before testing the saved flag. A zero flag skips the extra entry. |
| +283, +305 | Advance by 24 and call 0x259ef80 with the single-byte f key. |
| +312, +318, +350 | The compound and state checks can skip the closing brace. The store writes 0x7d after a capacity check. |

## Reconstruction and limits

[driver.rs](driver.rs) models a vector of the repository's Cancel
records and a byte flag. The model serializes a present flag as true.
The private wrapper and behavior outside valid boolean values are
unknown. [build.sh](build.sh) reuses the [compact serializer](../RE-005-action-compact-25e68b0/)
with sequence traversal inlined and an explicit error for a raw token
in a named-field callback. The latter is a build choice. Neither key
in this writer is a raw token. Conversion of the vector is outlined
behind a function taking a reference to the vector. The direct-vector
control is 866 bytes and moves the two loads to +267 and +271 in the
writer itself. It emits the array delimiter at +295.

[Object bytes](bodies.bin) and [comparison](census.json) cover one
relocation-qualified FDE. Two builds agree. 517/565 bytes match raw
and 513/513 match outside three PC32, nine PLT32 and one GOTPCREL
operand. Each operand is four bytes with addend -4. The linked calls
and data references are checked separately. CIE and FDE range and
instructions agree after excluding the CIE distance and start PC.
No writer LSDA or vtable operand was found. Truncation fails. Flipping
a bit in each byte rejects every fixed-byte change and changes the
resolved destination for every masked change. Fresh pairs must agree
exactly. Replay against the saved pair permits Rust symbol hash suffix
changes while preserving symbol sharing.

The list helper is 1,456 bytes against 1,582 and the vector loads
occur at +14 and +18. Header, flag and reserve lengths differ too.
Escape and syntax agree outside relocations. List and syntax unwind,
helper closure, data placement and the separate pretty writer at
0x25e5ac0 remain open. No helper credit or gate change.

## Replay

From the repository root on Linux x86-64 with Rust 1.95.0, binutils
2.42, Python 3 and pyelftools 0.33. [Offline output](offline.log)
uses two builds and one locked dependency directory. Neither the
captured ELF nor the probe is executed.

```sh
x=research/work-items/RE-005-action-cancel-25e56a0
export CARGO_TARGET_DIR="$PWD/work/margindeps"
bash "$x/build.sh" work/cancele
bash "$x/build.sh" work/cancelf
python3 -B "$x/census.py" --builds work/cancele work/cancelf
python3 -B "$x/census.py"
python3 -B -m unittest tests.test_action_wire_evm_pretty_115 tests.test_action_wire_enum_calls_115
(cd "$x" && sha256sum -c MANIFEST.sha256)
```

Add --write to the two-build command to refresh the evidence.
Initial registration uses `python3 -B "$x/register.py"` and `make catalogue`.
