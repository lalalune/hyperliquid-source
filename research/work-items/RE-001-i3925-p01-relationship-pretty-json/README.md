VaultRelationship Parent content, pretty JSON writer (#3925, component vaults)
==============================================================================

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison of ELF virtual addresses;
no captured program was run.
Compiler: rustc 1.95.0 (59807616e), release, `lto = "thin"`, `overflow-checks = true`, prefixed jemalloc;
bin crate `codegen-units = 4`, library crate `vrl` `codegen-units = 2`; serde 1.0.229 and serde_json 1.0.154 from
`src/node-runtime/vendor`.

Result
------

Three functions on the vaults-p01 part list equal #115 outside relocation fields and are newly registered:
`0x2868d80`, `0x444c4b0`, `0x4d63610` (607 bytes each, 1,821 bytes, 1,638 raw-equal). Each is the
`__AdjacentlyTagged` helper that serde_derive emits for the content of the struct variant
`VaultRelationship::Parent { child_addresses }` of

```rust
#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum VaultRelationship { Normal, Child, Parent { #[serde(rename = "childAddresses")] child_addresses: BTreeSet<User> } }
```

serialized with `serde_json::to_string_pretty` (writer `&mut Vec<u8>`, `PrettyFormatter`).

Observations (from #115 disassembly): each copy writes `{`, calls the out-of-line `SerializeMap::serialize_key::<str>`
with the 14-byte key `childAddresses`, writes `": "`, calls `Serializer::collect_seq` for the set, and closes the
object with the pretty indentation loop. The only caller of each copy is a 1,520-byte `VaultRelationship` pretty JSON
serializer (`0x28bb8a0`, `0x44a8150`, `0x4d800c0`), which writes the `type` key through
`serialize_entry::<str, &str>` with the variant name, then the `data` key, before calling it.

Build devices (not claims about the node): the same type alone in one crate gives a 524-byte helper that calls
`serialize_entry` out of line, at every codegen-unit count tried (1 to 32). Eight internally tagged enums serialized
as pretty JSON (company sharing the tag writer) in the library crate, plus a few structs with `BTreeSet<User>`
fields, give the #115 body at library `codegen-units = 2`. Without the tagged-enum company, `codegen-units = 3` gives
a 607-byte body that differs in one store (`add [len], 2` against `add rsi, 2; mov [len], rsi`). These sweeps were
interactive and are not in `offline.log`; the log covers the packet build only.

Relocation fields are read from #115 and each destination is checked (`census.json`): the key string is data-equal,
panic locations name serde_json `ser.rs`; `serialize_key`, `collect_seq` and `do_reserve_and_handle` carry the same
symbol as the #115 callee but have another size in this build and are not claimed. Every single-bit change outside
relocation fields is rejected (1,629 sites). The outer 1,520-byte serializers are not matched (1,698 bytes here).

Replay
------

```sh
p=research/work-items/RE-001-i3925-p01-relationship-pretty-json
bash $p/rebuild.sh TARGETDIR
python3 -B $p/packet.py --packet $p --verify
cd $p && sha256sum -c MANIFEST.sha256
```
