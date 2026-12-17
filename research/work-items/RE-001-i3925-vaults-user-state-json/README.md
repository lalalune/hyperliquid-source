VaultUserState JSON pretty serializer (#3925)
=============================================

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison of ELF virtual addresses;
no captured program was run.
Compiler: rustc 1.95.0 (59807616e), release, `lto = "thin"`, `overflow-checks = true`; the binary crate uses
`codegen-units = 4`, the `vlt` library crate `codegen-units = 2`.

Result
------

One complete function (702 bytes, 615 raw-equal) equals #115 outside relocation fields and is newly registered.

| Function | Address | Bytes | Component |
| --- | --- | ---: | --- |
| `VaultUserState` Serialize into serde_json `PrettyFormatter` (keys `o`, `n`, `v`, `l`) | `0x28ba7f0` | 702 | vaults |

It is called from the serde_json pretty `collect_seq` instance `0x255a640` (call at `0x255aa2d`).

Relocation fields are not predicted by a link. Their values are read from #115 and each destination is checked
(constants by content, panic locations by crate file, line and column, helpers against the body in the same build).
`census.json` lists every field with its verdict. Helpers marked `function differs` have another size in this build
and are not claimed. Every single-bit change outside relocation fields is rejected (614 sites).

Source
------

`harness/` is MIT Rust written for this packet:

- `vlt/` is the Vault harness of `RE-001-i3925-vaults-vault-rmp-serialize`, with `primitive-types::H160` replaced by a
  local 20-byte address type serialized as `0x`-hex (taken from `RE-007-node115-vaults-identity-batch-8`), because
  `impl-serde` is not vendored here. It is built with `codegen-units = 2` for a Vault field clone that another
  packet registered first; that window is not part of this packet.
- `src/main.rs` declares `FollowerOwnership` with `f: f64, b: u64` and `VaultUserState` with
  `o: FollowerOwnership, n: i64, v: Time, l: Time` (type names ours, serde keys from the target) in separate modules,
  and serializes vectors of them with rmp-serde and `serde_json::to_string_pretty`.
- serde_json is the vendored 1.0.152 (see `RE-001-i3925-vaults-relationship-json` for why).

`packet.py` is the verifier of `RE-001-i3925-vaults-relationship-json`, changed to also read the binary crate own
post-ThinLTO objects (`*.rcgu.o` with a `thin-lto-after-pm.bc` beside them).

Open
----

- The msgpack VaultUserState serializers `0x28baab0` (1,087 B), `0x44a7740` and `0x4d7f960` (1,095 B) do not match:
  this build gives 469 and 789 bytes (`offline.log`). The target inlines the `FollowerOwnership` fields and writes
  the `n`, `v`, `l` keys through `write_str` calls.
- The second JSON copy `0x44a7170` / `0x4d7f660` (755 B) calls the `FollowerOwnership` serializer, `write_i64` and
  `SerializeStruct::end` out of line; this build does not produce it.
- No gate changes.

Replay
------

```sh
p=research/work-items/RE-001-i3925-vaults-user-state-json
bash $p/rebuild.sh TARGETDIR
python3 -B $p/packet.py --verify
cd $p && sha256sum -c MANIFEST.sha256
```
