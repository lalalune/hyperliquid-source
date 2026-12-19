# RE-005 #3912 · Pretty JSON data field at 0x59d7580

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 9a8b13e0d1. Static ELF analysis and Rust compilation only.

## Evidence

The SendToEvmWithDataAction writer at 0x592bb00 calls 0x59d7580
at 0x592bcf7. The callee spans [0x59d7580, 0x59d7649), file offsets
[0x59d6580, 0x59d6649). It loads four bytes of key text at 0x45a158
(data) and calls 0x510d230 at 0x59d75a0. It stores a colon and space
at 0x59d75c6. The loads at 0x59d75d4 and 0x59d75d8 read two words
from +8 and +16 of the same record. The call at 0x59d75df passes
them to the [hexadecimal JSON writer](../RE-005-i3912-action-evm-json/)
also used for evmRawTx. It sets byte +32 in the formatter to one
without testing a value-writer result.

The [probe](probe.rs) models that record using the project's EvmBytes
layout. Borrowing the record preserves both loads in the field body.
Owning it moves those arguments into registers and produces 208 bytes.
This distinguishes code generation in this probe. The original ownership
and the meaning of the fourth word remain unresolved. Message contains
only enough fields to share serializer methods. Keeping grow and the
text writer as separate roots preserves their calling conventions.

## Comparison

Two clean builds produce the same [201-byte STT_FUNC](bodies.bin).
172 bytes agree raw and 169/169 agree outside eight zero four-byte
RELA operands with addend -4. The [census](census.json) checks the
literal key, unreachable message, ser.rs line 664 column 42 and
the syntax and panic slots at 0x64e0b08 and 0x64df730. Build path
prefixes differ. Ten CFI rows match. Neither side has an LSDA.
No vtable operand was observed.

The [log](offline.log) includes the owned control. The replay rejects
Data as the key, both extent changes and a bit flip per byte including
the measured displacements. Independent link placement remains open.
All three direct helper sizes differ in this build. The key writer
at 0x510d230 is 515 versus 520, the text writer at 0x50b45f0 is 228
versus 235 and reserve at 0x5963a10 is 298 versus 142. The separate
text writer comparison is covered by test_action_wire_evm_json_115.py.
Only this serde_json 1.0.154 field is registered as a foundation
dependency. No parent, helper or gate credit. Next compare the borrowed
writer projection used in the separate text probe within this build.

## Reproduce

From the root on Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python
3.12, pyelftools 0.33, Bash and GNU binutils. The build script makes a
scratch serde_json copy. It outlines serialize_key, serialize_field,
Error::syntax and the escape loop, and inlines serialize_value.
The probe uses ThinLTO, overflow checks, one codegen unit and
thresholds of 250. No captured or rebuilt executable runs.

```bash
p=research/work-items/RE-005-i3912-evm-data-field
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build -j4 --release --offline --locked --target x86_64-unknown-linux-gnu -p node115-alt-trading-action-serialize -p serde_json -p serde -p tikv-jemallocator --manifest-path research/work-items/RE-010-alt-action-serializers/harness/Cargo.toml --target-dir work/deps71fresh
for i in a b; do
    bash "$p/build.sh" "$PWD/work/deps71fresh" "$PWD/work/eve71$i"
done
python3 -B "$p/census.py" work/eve71{a,b} >work/everify71.log
diff -u "$p/offline.log" work/everify71.log
python3 -m pytest -q tests/test_action_wire_evm_json_115.py
objdump -d -Mintel --start-address=0x59d7580 --stop-address=0x59d7649 artifacts/node/115/hl-node
```

Capture used --record followed by --register via the registry helper.
