# RE-005 #3912 · AgentSendAsset nonce in pretty JSON at 0x4718d40

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 385e3aa69b. One vendored serde_json field helper. This closes
the [earlier 189-byte negative comparison](../RE-010-i3912-nonce-json-field/README.md)
with a separate build. Static analysis only.

## Observations

ELF VAs. The 1,344-byte FDE at 0x46ca720 passes AgentSendAssetAction
to 0x471ba50. At +789 it loads a word from payload +0x90 into rsi
and takes the compound address at rsp+8. It calls 0x4718d40 at
0x46caa41. A nonzero result skips the call to 0x4719120.

The measured .text FDE is [0x4718d40, 0x4718e01). Decimal offsets
are relative to its start. The byte at the compound base must be zero
at +9 or the +112 path builds error code 10 and calls through
0x64e0b08 to 0x5c54800. The key call at +32 takes five bytes from
0x7da3d2, nonce. A second tag check at +37 branches to a panic for
tag one. Capacity minus length at most one branches to +163 to reserve
two bytes. The store at +70 writes colon and space. At +84 the writer
is reloaded, the saved scalar is forwarded and +90 calls 0x43cdf40.
Success sets the flag at delegate +32 and returns zero.

## Reconstruction and checks

[driver.rs](driver.rs) roots an outlined constant-key SerializeStruct
field with a u64 by value. It retains a variable-key serializer and a
second reserve element type. [profile.py](profile.py) specializes the
temporary [borrowed pretty writer](../RE-005-i3912-pretty-force-epoch/profile.py)
to test Map first. Testing RawValue first gives the same extent and
changes only bytes +11 and +12 outside relocations. On valid two-tag
values the tests are equivalent. Invalid enum values are outside the model.

Two fresh rustc 1.95.0 builds reproduce [bodies.bin](bodies.bin) and
[census.json](census.json) with the RE-010 rmp0814 lock, serde 1.0.229,
serde_json 1.0.154, ThinLTO, overflow checks, two codegen units and inline
hint threshold 225. The original compiler settings are unknown.
One of one FDEs qualifies, zero raw equal and zero unmatched. 161/193
bytes match raw. All 161 bytes outside eight four-byte PC32, PLT32 and
GOTPCREL operands with addend −4 match in the object and linked body.
CIE, range and CFI agree after excluding CIE distance and initial PC.
Neither FDE has LSDA. Replay rejects truncation and flips a bit in each
byte, checking that changes inside masks redirect operands.

The integer, syntax and panic helpers agree outside their relocations.
Key and reserve differ in length, 522/520 and 127/142 compiled/node.
The panic source path and line differ. No vtable dispatch observed.
Exception metadata for syntax, nested operands, placement and integrated
identity remain open. No helper or gate credit. Next compare key code
generation with the 520-byte build in the bridge entry packet.

## Reproduce

From the repository root with fresh directories and cached locked crates.
[offline.log](offline.log) records versions, digests and results. Neither
ELF is run.

```sh
d=research/work-items/RE-005-i3912-pretty-nonce
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/l72/nna
bash "$d/build.sh" work/l72/nnb
python3 -B "$d/census.py" --builds work/l72/nna work/l72/nnb
python3 -B "$d/census.py"
```

Regenerate with the two-build command and `--write`. Register on an
unregistered base using `python3 -B "$d/register.py"` and `make catalogue`.
