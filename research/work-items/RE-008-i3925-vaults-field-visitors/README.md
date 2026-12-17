# RE-008: which keys does the node #115 `Vault` decoder accept, and in what field order?

- Component ID: `vaults` (issue #3925)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source: independent Rust in `src/node115-vaults-field-visitors` (MIT), reusing the matcher
  macro of `src/node115-staking-field-visitors`; no upstream source.
- Claim status: **observation** for the byte comparison, the key strings, the field order, the
  `pool_user` alias and the ignore slot; **inference** for the record name `Vault` (from the
  callers, see Evidence). Windows are relocation-qualified, not raw-equal: 112 of 7,842 bytes
  are relocation fields (jump-table and constant-pool displacements).
- Scope included: the serde field-identifier visitors (map key to field selector) of the
  `Vault` record, 8 complete `.text` FDEs, 7,842 bytes, all newly registered (none of the
  extents was in `research/byte-windows.json` before).
- Scope excluded: the `visit_seq`/`visit_map` bodies that consume the fields, the field value
  types, the `Vault` `Serialize` bodies (e.g. FDE `0x28b9e30`, 808 B, still unregistered), and
  the full `vaults` identity gate (not requested; `identity` stays `false`).

## Reproduce

```sh
(cd research/work-items/RE-008-i3925-vaults-field-visitors && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-i3925-vaults-field-visitors/verify.py --self-test
python3 research/work-items/RE-008-i3925-vaults-field-visitors/verify.py --scan
python3 -m unittest tests.test_node115_vaults_field_visitors -v
cargo +1.95.0 test --offline --locked --manifest-path src/node115-vaults-field-visitors/Cargo.toml
```

`verify.py` needs `rustc 1.95.0 (59807616e 2026-04-14)` via `rustc +1.95.0` and Python 3
(standard library plus `tools/byte_progress.py`). It compiles `src/lib.rs` with
`--edition=2021 --crate-type=lib -C opt-level=3 -C overflow-checks=on -C relocation-model=pic
-C lto=off --emit=obj` into a temporary directory and reads the target statically; nothing from
the captured binary is executed. `register.py` writes the windows into the vaults shard
`research/byte-windows/fp-vaults.json` (idempotent, via `tools/vaults_registry_i3925.py`).
`offline.log` holds the commands and outputs behind every number here.

## Evidence

Coordinates are ELF virtual addresses. Every window is one complete `.eh_frame` FDE whose
extent comes from the FDE that `.eh_frame_hdr` lists for the start address.

| Form | Error layout (Ok tag) | Target FDE starts | Bytes each |
| --- | --- | --- | ---: |
| text key `visit_str_rmp` | MessagePack (9) | `0x28606a0` `0x443e420` `0x4d60c90` | 609 |
| text key `visit_str_json` | JSON (0) | `0x2860430` `0x443e690` | 609 |
| raw-bytes key `visit_bytes_rmp` | MessagePack (9) | `0x285fdf0` `0x443ddc0` `0x4d60650` | 1,599 |

Keys in field order (index): `name`(0) `description`(1) `create_time`(2) `vault_user`(3,
alias `pool_user`) `leader`(4) `user_states`(5) `leader_commission`(6) `is_closed`(7)
`lockup_duration`(8) `allow_deposits`(9) `relationship`(10) `always_close_on_withdraw`(11)
`s`(12); any other key selects the ignore slot (13). Read from the target's compare immediates
and 16-byte constant pools (`0x2860430` disassembly), then confirmed by the rebuild.

- Byte comparison (`tools/byte_progress.py::compare`): 8/8 windows relocation-qualified,
  0 non-relocation differences, 7,730 raw-equal bytes.
- Data references: every relocation field is resolved on both sides and the referenced data
  compared: 4 sixteen-byte compare constants per text-key window and one 24-entry jump table
  per window (block offsets equal); 28/28 equal.
- Record name (inference): every one of the 8 windows has a direct caller (FDEs `0x1aec430`,
  `0x1ec1710`, `0x3112830`, `0x3feb630`, `0x498ca00`) that references the string
  `struct Vault with 13 elements` (see `comparison.txt`); the 13 recognised fields match that count.
- Forms present: `verify.py --scan` shows no target instance of `local_str_*`,
  `visit_bytes_json`, `local_bytes_rmp` or the `key_from_*` wrappers (negative results
  recorded in `offline.log`); those forms stay in the crate only for interface parity.

## Negative controls (`--self-test`, 6/6 rejected)

1. one non-relocation byte flipped; 2. a one-byte-shorter extent; 3. the JSON-layout matcher
against a MessagePack-layout window; 4. uniqueness: all 33 other `.text` FDEs with the length
of a planned function are rejected; 5. a tampered compare constant behind an unchanged
relocation field; 6. a start address that is not an FDE start.

## Results and limitations

| Metric | Value |
| --- | ---: |
| Newly registered `vaults` windows | 8 (7,842 B) |
| `vaults` registered windows / bytes after registration | 137 / 35,648 B (was 129 / 27,806 B) |
| `vaults` raw-equal windows | 115 / 137 (unchanged; these 8 carry relocation fields) |

- Unknown: the field value types and the decoder bodies; why the record carries a one-letter
  key `s` as its last field; which serde attribute produced `pool_user` (an alias is the
  simplest explanation, but `rename`/`alias` cannot be told apart from the matcher alone).
- Gate request: none.
