# RE-009 · ABCI rmp_serde serialize_field for the hcm enum, 0x56764b0 matched

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` stays incomplete. This packet registers 212 new bytes (one window). It changes no gate.

## Observations (committed output: offline.log, compiled.json)

- `0x56764b0` (212 B) receives the enum value as a byte (`mov ebp, edx`). When the runtime struct-map flag at serializer +0xb is set, it writes the constant 3-byte key `hcm` (`0x929391`). It then writes the variant name with `rmp::encode::str::write_str` (`0x57cf860`): 0 `disabled` (`0x459bf8`, 8 B), 1 `reduceOnly` (`0x929076`, 10 B), 2 `enabled` (`0x928f78`, 7 B). It returns success as 0x8000000000000004 and errors in the 0x8000000000000000 niche form.
- Callers: `0x5480cf0` in registered abci window `0x5480950` and `0x5481ca0` in `0x5481900`. The census over every 212 B FDE finds only this copy.
- The probe in `probe/` is the u64 serialize_field workspace (crate `fu`, rmp-serde 1.3.0, serde 1.0.228, rustc 1.95.0, thin LTO, 16 codegen units). It adds a `derive(Serialize)`, `rename_all = "camelCase"` enum `HcmMode { Disabled, ReduceOnly, Enabled }` and four structs of six `HcmMode` fields whose last key is `hcm`. Its `SerializeStruct::serialize_field` instance for `HcmMode` is relocation-qualified against `0x56764b0`: 184 of 212 bytes are raw-equal, and the relocation fields are the four string loads and four `write_str` calls. Every rodata field is bound to the expected node string (compiled.json `links`).
- Negative controls: when one struct ends in `hcm_mode`, the key is no longer constant (207 B, not qualified). With a fourth variant the body is 266 B and not qualified.

## Inferences

- The node type behind `hcm` is a fieldless enum serialized by derive with camelCase variant names, in this declaration order. The Rust type name and the meaning of the field are not established here. The name `HcmMode` is a probe label.

## Reproduce

```
python3 research/work-items/RE-009-node115-abci-rmp-hcm-mode-serialize-field/record.py --out /tmp/hcmv
python3 -m unittest tests/test_abci_rmp_hcm_mode_serialize_field_115.py
```

Without `--write` the script rebuilds and checks the committed outputs. It runs `cargo fetch --locked` once (crates pinned in `probe/Cargo.lock`), then `cargo build --locked --offline` with rustc and cargo 1.95.0. Nothing executes the node binary.
