# RE-012 #3927 runtime initialization and string descriptors

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which complete data objects contain the unresolved addresses
used by the two translation routines, settings readers and six groups of string
references in the [field audit](../RE-012-i3927-relocation-audit/README.md).

## What the readers establish

| Address | Rust witness | Bytes | Target constraint |
| --- | --- | ---: | --- |
| 0x64f0210 | Settings lazy cell | 456 | 0x15a20a0 and 0x50d96c0 load through 0x64e0b40 and read the state at +448 |
| 0x64fdf90 | Address translations lazy cell | 32 | 0x4d566f0 and 0x4d56a00 use the base and offsets 8, 16 and 24 |
| 0x64bca30 | Once trait object table | 40 | Both translation routines pass this table and the state address to the call through 0x64df9f0 |
| 0x649dbf8, 0x649dca0 | Artifact name and directory | 32 | 0x4e4cbb0 and 0x4ec71b0 distinguish underscore and hyphen strings of the same length |
| 0x649f968 | Configuration error | 16 | Two references in 0x4faca70 |
| 0x64b0998 | Two indexed field names | 32 | 0x50da0e0 and 0x57c3920 pass two entries to 0x4d51ec0 |
| 0x64b6818, 0x64b6828 | Metadata and replica command names | 32 | 0x595aff0 and 0x595b1a0 reference separate descriptors |

The [object-only build](probe.rs) uses the 448-byte layout from the
[settings analysis](../RE-001-node115-foundation-settings/) and the
[download caller](../RE-012-i3927-node-runtime-dec24-wave34/harness/base/src/lib.rs).
The Option at +304 models the URL field. Other fields are layout placeholders.
The [address table](../RE-012-i3919-node-runtime-private-ip-table/) supplies the
pair type. The two external initializer names stand for target entries
0x1568b20 and 0x5b09ce0. Their 600-byte and 175-byte FDEs are hashed here.
Initializer behavior, shared settings ownership and original type names remain
outside this comparison. The shard records runtime use.

The compiler's force routine references a table with no drop pointer,
size and alignment eight, a shim at +24 and a closure at +32. Both 78-byte
targets match in the 66 bytes outside the three four-byte fields per body.
[Records](records.json) preserve the differences. The PC32 operand leads to
the same Rust source location in once.rs, line 219, column 49. The two
GOTPCREL fields resolve through 0x64df830 and 0x64dffd0. These checks do
not add function windows.

The [verifier](verify.py) consumes complete compiler sections, checks the
on-disk bytes unchanged and compares all 11 loader addends separately.
For strings it follows each object symbol and checks the literal at the
target address for the emitted length. The six descriptors use seven slots.
The two additional URL tables at 0x6400200 and 0x64a2048 share lengths
at 0x457900. Both resolve to the same four defaults in order. Every byte
of each pointer table belongs to a relocation. Neither contributes to the
[shard](../../data-windows/fp-node-runtime-lazy-data.json), which requires
bytes outside relocation fields. Both remain among the 17 open addresses.

## Evidence

Change types: non-ui

Test results: Linux x86-64, main 7bcf21c3e81 with these changes. A fresh
Rust 1.95.0 compilation reproduced all nine objects and both methods.
The verifier rejected 640 single-byte changes and 33 removed, shifted or
substituted loader slots. Twenty focused tests passed across the lazy data,
data inventory, Debug vtable, vtable closure and relocation audit suites.

Proof of change: The [previous audit](../RE-012-i3927-debug-vtables/offline.log)
had 479 of 503 .data.rel.ro and 12 of 17 .data addresses covered. This
comparison reaches 486 and 17 respectively. The 853 body comparisons and
open identity gate are unchanged.

Runtime logs: [Offline compiler, negative controls and field audit](offline.log).
No captured executable was run.

```sh
P=research/work-items/RE-012-i3927-runtime-lazy-data
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests.test_node_runtime_lazy_data_115
python3 -B research/work-items/RE-012-i3927-relocation-audit/verify.py --list
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
