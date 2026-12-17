# VaultRelationship JSON decoders, and two field visitors (#3925)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison of ELF virtual addresses.
Compiler: rustc 1.95.0 (59807616e), release, `lto = "thin"`, `codegen-units = 4`, `overflow-checks = true`.

## Result

Six complete functions (9,108 bytes, three bodies with two copies each) equal #115 outside relocation fields.

| Function | Copies | Bytes | Component |
| --- | --- | ---: | --- |
| `VaultRelationship` content seed, JSON | `0x2867730` `0x4447c70` | 3,391 | vaults |
| `Clearinghouse` field visitor `visit_str`, JSON | `0x2747080` `0x445dd80` | 908 | risk |
| `HashSignatureTracker` field visitor `visit_str`, JSON | `0x2747510` `0x41ff1e0` | 255 | abci |

Relocation fields are not predicted by a link. Their values are read from #115 and each destination is checked:
jump tables label by label, constants and `&str` tables by content, panic locations by crate file, line and column,
helper functions against the body in the same build. `census.json` lists every field with its verdict.

The same build gives the `visit_seq` pair `0x2863eb0` `0x4445600` (226 bytes). Those are already registered by
`RE-002-node115-harness-rematch-01` and are not counted here.

## What the sources establish

- `VaultRelationship` is adjacently tagged (`type`, `data`): `normal`, `child`, and `parent` with `childAddresses`, a set of addresses.
- `Clearinghouse` declares `bridge2_withdraw_fee` before `daily_exchange_scaled_and_raw_vlms`. The harness this one
  derives from (`RE-010-alt-trading-state-json-trackers-and-value`) has them the other way round and misses both copies by two bytes.
- `HashSignatureTracker.qrs` also accepts `quorum_l1_hashes`.
- The node uses its own `z_vendor/serde_json`. All 59 distinct panic locations of that path fit the sources of 1.0.151
  and 1.0.152; those of 1.0.154 and 1.0.157 do not fit (`serde_json_lines.py`). This bounds the version and does not
  exclude private changes.

## Open

- `0x2863220` and `0x4443c50` (`visit_map`, 2,816 bytes) do not match. The closest build has 2,821 bytes. The target builds the
  key seed after `has_next_key`, this build before it.
- `0x2867660` and `0x4447ba0` (199 bytes, seed over buffered content) do not match: the target keeps the `parent` case in a
  separate function.
- Helpers marked `function differs` in `census.json` have another size in this build. They include `peek_error`,
  `StrRead::parse_str` and the unit readers. They are not claimed.
- No gate changes.

## Replay

```sh
p=research/work-items/RE-001-i3925-vaults-relationship-json
bash $p/rebuild.sh "$(mktemp -d)"
python3 -B $p/packet.py --verify
python3 -B $p/serde_json_lines.py
(cd $p && sha256sum -c MANIFEST.sha256)
```
