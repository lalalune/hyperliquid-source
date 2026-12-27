# RE-002 #11389 · Compact JSON error-code map entry at 0x173e180

Foundation, dependency `vendored-crates`. Reference and source base
`e558ef9e57044b574eaedf34351c5647cdc0fb97`. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends.

## Result

What value makes the compact map writer branch before formatting a signed
integer? An eight-variant enum in [main.rs](main.rs) reproduces the entire
`0x173e180..0x173e319` FDE. Rustc 1.95.0 emits a 409-byte
`SerializeMap::serialize_entry::<str, Code>` for serde_json 1.0.154
with a borrowed byte vector, serde_core 1.0.229 and itoa 1.0.11.
The object and node agree on 369 raw bytes and all 369 bytes outside
ten four-byte ELF RELA fields. Unwind records agree. Only this writer
receives credit.

## Observations

After the string-key call at `0x173e1ca`, the serializer appends
a colon and dispatches through the eight signed table entries at
`0x47f4bc`. Each points into this function. The object carries eight
separate R_X86_64_PC32 references back to the same text section.
For a slot at byte offset q, subtract q from the symbol value plus
the addend to recover the corresponding function offset.

| Tag | Node destination | Signed value |
| --- | --- | --- |
| 0 | 0x173e200 | -32700 |
| 1 | 0x173e221 | -32007 |
| 2 | 0x173e20e | -32600 |
| 3 | 0x173e215 | -32601 |
| 4 | 0x173e207 | -32009 |
| 5 | 0x173e228 | -32602 |
| 6 | 0x173e22f | -32603 |
| 7 | 0x173e21c | signed payload at +4 |

All arms reach the decimal writer at `0x1704b70`. The key writer
`0x173d560` and three reserve calls to `0x16e0cd0` account for the
other PLT32 fields. The two GOTPCREL operands resolve to the dynamic
memcpy slot and a relative slot for the panic routine. The three PC32
operands address the table, a 40-byte panic message and a location
record. Both paths end in ser.rs at line 641, column 42. File prefixes
and the vendor directory name differ. [records.json](records.json)
records the ten operand destinations and the two body hashes.

The signed codes suggest a JSON-RPC error. Enum names, field names
and the source crate owning the value remain inferences. The extra
writers and capacity helpers in the probe keep common calls out of line.
They provide no additional coverage.

## Reproduction

Run from the repository root with Python 3 and Rust 1.95.0 with
x86_64-unknown-linux-gnu installed. The comparator reads the ELF as
data. It builds only the local probe using locked offline dependencies,
an empty Cargo home, checked overflow, two codegen units and a no-op
linker. No executable is run. The first capture used `--write`.

```sh
p=research/work-items/RE-002-node115-rpc-error-entry
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_rpc_error_entry_115.py
```

[offline.log](offline.log) records two clean builds, two same-length
source controls changing separate error codes, eight code-bit changes
and ten displacement changes. Every control fails comparison.
No gate change is requested.
