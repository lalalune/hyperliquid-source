# RE-002 · serde_json errors and dispatch tables

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild [12 complete FDEs](windows.json) with the
[serde_json 1.0.154 probe](../RE-002-node115-json-randomstate-drop-link/probe/Cargo.toml).
The [compiler sections](source-code.bin) agree in 3,702 of 3,988
bytes before relocation. All 3,988 [linked bytes](linked-code.bin)
agree with zero masking. Six registered bodies account for 3,361
bytes with 269 previously different positions. The other six cover
627 additional bytes. No trial result is included.

| Start | Role | Before | After |
| --- | --- | ---: | ---: |
| 0x5c4f710 | Value unexpected | 138 | 142 |
| 0x5c53d40 | fmt Error Debug | 21 | 25 |
| 0x5c53d60 | String write_char | 268 | 270 |
| 0x5c53ee0 | String Debug | 17 | 20 |
| 0x5c53f00 | make_error | 1,975 | 2,072 |
| 0x5c54880 | String drop | 18 | 21 |
| 0x5c549d0 | Error Debug | 281 | 323 |
| 0x5c54b60 | Error Display | 86 | 102 |
| 0x5c54bd0 | invalid_type | 83 | 94 |
| 0x5c54e90 | ErrorCode Display | 529 | 628 |
| 0x5c55ab0 | String write_char | 268 | 270 |
| 0x5c55dd0 | String drop | 18 | 21 |

## Independent placement

* Compute the target of each compiler jump-table entry from its PC32
  addend, slot offset and function start. Check instruction boundaries
  in the source object. All six entries at 0x945250 and all 25 at
  0x945f00 match. The second table ends exactly where a unique run
  of 27 compiler literals starts. This run spans 681 bytes including
  the 23 ErrorCode messages. Three format strings have unique
  independent placements.
* Fifteen Rust panic Locations in compiler section order identify
  a unique data.rel.ro sequence starting at 0x64c2140. Check the
  paths, lengths, lines and columns. For error.rs the Cargo cache
  path maps to the observed Mainnet z_vendor/serde_json path. The
  sequence also contains the 48-byte Write vtable and the 32-byte
  Debug vtable. Check their raw bytes, relocation roles, destinations
  and surrounding 16-byte code alignment. The 25-byte Visitor
  specialization has the same unlinked code as fmt Error Debug.
  The Debug vtable and the ordered Error literal identify the latter.
* Sixteen disjoint FDEs provide evidence only. The [report](linked-comparison.json)
  records both complete compiler witnesses and prior source links.
  The two write_str witnesses each initially have 45 shape matches.
  One follows each write_char at the next aligned start. The first
  is also located by the Write vtable. Its write_fmt slot selects one
  of 83 similar methods immediately before the second String drop.
  Both write_str witnesses call the same reserve helper.
* The 134-byte custom method has eight shape matches. It immediately
  precedes ErrorCode Display and independently calls make_error via
  its sole GOT slot. A separate ParserNumber method identifies the
  invalid_type entry through three calls. The 94-byte neighbor at
  0x5c54c30 uses the invalid value template. Its current census
  label alone cannot settle that specialization, so it stays open.
* The original project graph, compiler-unit identity where the source
  aliases agree, and exact dependency versions remain unresolved.
  Earlier [partial evidence](../RE-002-node115-serde-json-helper-link/)
  remains unchanged. The result gives no whole-library or runtime claim.

## Offline replay

```sh
p=research/work-items/RE-002-node115-json-error-tables-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir work/json-error-tables
python3 -B "$p/rebuild.py" --objects work/json-error-tables/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two Rust 1.95.0 builds reproduced all hashes. The [replay](rebuild.py)
uses 52 PC32, 27 GOTPCREL and seven PLT32 fields. All 86 individual
binding shifts fail with 87 combined differences. All 3,139 alternate
bindings fail with 8,747 combined differences. It also rejects 12
shifted bodies, 31 altered table targets, two shifted tables, ten
exchanges of vtable entries and a shifted Location sequence.
Separate checks rejected 3,988 one-byte source mutations and three
conflicting registry inputs. No captured executable ran.
