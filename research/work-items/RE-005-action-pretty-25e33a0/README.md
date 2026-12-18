# RE-005 #3912 · Pretty JSON for leverage and isolated margin

Component action-wire. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ea08a1903171829b6915179c1412e7798c29d2c8. Static only. Can the two
payloads be distinguished and reproduced including the zero-width indent
path that earlier one-unit builds lost?

## Observations

[census.py](census.py) follows the [dispatch leads](../RE-005-i3912-action-enum-calls/operands.tsv)
in the FDE at 0x2bc95f0. Each checked 100-byte block adds eight to rdi,
loads Action, variant, type and wire tag with their lengths, and calls
the named payload. [census.json](census.json) preserves the blocks, FDEs,
displacements, literal and call destinations. All addresses are ELF VAs,
ends exclusive. Offsets below are decimal bytes from the payload start.

| Variant | Wire tag | Call | .text range | FDE | Raw | Equal off relocations |
| --- | --- | --- | --- | --- | ---: | ---: |
| UpdateUserLeverage | updateLeverage | 0x2bcb2ca | 0x25e33a0..0x25e3842 | 0xd2bd88 | 1080/1186 | 1070/1070 |
| UpdateIsolatedMargin | updateIsolatedMargin | 0x2bc9bd2 | 0x25e4820..0x25e4cc2 | 0xd2be5c | 1080/1186 | 1070/1070 |
| Cancel (control) | cancel | 0x2bca8ee | 0x25e5ac0..0x25e5dcc | 0xd2c048 | 708/780 | 700/700 |

The two new writers pass three fields at +40 to 0x260fcc0. The asset
key call at +116 precedes the dword load at +182 from payload +4 or +8.
At +253 they load isCross or isBuy from +8 or +12 before writing its
key. The test at +336 uses bit zero. At +428 they load leverage as a
dword or ntli as a qword from offset zero. The last key calls are at
+445 and +446. Integer formatting calls at +518 and +520 go to
0x25fb8f0 and 0x25fb780 respectively. These offsets and widths agree
with the [compact writers](../RE-005-action-margin-25e3850/).

The closing path guards a decrement against depth zero. After the
newline, zero remaining depth skips the indent loop. For positive depth
with an empty indent slice, both store the length again at +759. The
nonempty loop calls memcpy through rbp at +712. Cancel has the same
distinction at +529 and +456. Its collection call to 0x255ccc0 at +195
has a nonzero-result exit at +200 before the optional f key. CancelByCloid
at 0x25e2570 has the same size but passes a 19-byte name instead of 12
and calls 0x2524b60 there.

## Build and controls

[driver.rs](driver.rs) models the tagged borrowed writer and payloads
using the repository's Cancel, a u32 asset, a bit flag, NonZeroU32 leverage
and signed i64 ntli. Private types and the nonzero invariant are inferred.
The cancellation control keeps the result of the separate vector writer
opaque to preserve the fallible call boundary. No runtime error contract
or behavior for invalid representations is inferred.

[build.sh](build.sh) uses a scratch copy of serde_json 1.0.154 and the
[pretty writer profile](../RE-005-i3912-pretty-signature/profile.py).
It forwards the inner writer for signed formatting, shares the invalid
state panic site, and adds [fields.rs](fields.rs) for asset conversion
and object termination. The indentation loop delegates each slice append
to a separate function in the library. ThinLTO inlines this call in the
final binary. Forcing early inlining of just this append loses the +759
store and gives 1182 bytes in both update writers. The Cancel control
still has 780 bytes but fails at fixed offset +72 with different branches
and a relocated syntax error block. No target bytes enter compilation.

Two builds with rustc 1.95.0, opt-level 3, checked overflow, ThinLTO and
one driver codegen unit reproduce the [unlinked sections](bodies.bin)
and comparison records. The checker tests the full object and linked
extents against the ELF, including CIE and FDE range and instructions
apart from the CIE distance and initial PC. None of the three has an
LSDA. Only actual four-byte PC32, PLT32 and GOTPCREL operands with
addend -4 are masked. One bit per byte is flipped. Each fixed change
fails and each masked flip changes its destination. Truncation, swapping
the updates, and substituting CancelByCloid fail.

Two new relocation-qualified windows, zero raw-equal windows, 2160/2372
raw bytes and 2140/2140 fixed bytes. The 58 relocation fields remain
placement gaps. The [earlier Cancel comparison](../RE-005-i3912-alt-serializers-layouts/)
already owns 0x25e5ac0. It is excluded from registration and totals.

## Helper limits

Both u32 sites in the leverage build call a five-byte jump to one itoa
writer. Its 321 bytes match 0x243bf10 and 0x25fb8f0 off relocations with
equal CFI. The i64 writer matches 0x25fb780 similarly over 366 bytes.
The memcpy slots resolve to GLOB_DAT on both sides. No vtable call was
identified. The indentation reserve matches 0x231e050 off relocations
but its unwind differs. Other reserve sites call a 127-byte version
against 142. Syntax matches off relocations with LSDA still open. The
two panic functions have equal lengths and unwind, with no object
comparison here. The diagnostic lines move from 664 and 2032 to 2326
and 2342. Header, key and Cancel collection writers have build/target
lengths 753/784, 515/520 and 1926/1739. Final data placement, nested
calls and whole-component identity stay open. No helper or gate credit.
Can 0x255ccc0 be reproduced by separating the element
writer from sequence traversal?

## Replay

From the repository root on Linux x86-64 with rustc 1.95.0, binutils
2.42, Python 3 and pyelftools 0.33. Use fresh output directories.
Only static probes are built. Neither ELF is run. [Offline log](offline.log).

```sh
d=research/work-items/RE-005-action-pretty-25e33a0
export CARGO_TARGET_DIR="$PWD/work/freshdeps74"
bash "$d/build.sh" work/pretty74c
bash "$d/build.sh" work/pretty74d
python3 -B "$d/census.py" --builds work/pretty74c work/pretty74d
python3 -B "$d/census.py"
python3 -B -m unittest -v tests.test_action_wire_evm_pretty_115 tests.test_action_wire_enum_calls_115 tests.test_action_wire_cancel_binding_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on the two-build command to refresh the binary and census.
Registration uses `python3 -B "$d/register.py"` and `make catalogue`.
