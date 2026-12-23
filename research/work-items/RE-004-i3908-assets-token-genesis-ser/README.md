# RE-004 node #115: TokenGenesis rmp serializer

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component assets (issue 3908), found by the risk lane (issue 3916).
Crate: `src/node115-assets-token-genesis-ser`, rustc 1.95.0, ThinLTO, 16 codegen units, dependencies from the repository vendored sources.

## Result

2 complete FDEs, 2129 bytes: every byte outside relocation fields is equal (2015 raw-equal bytes, 124 bytes in relocation fields).
The relocation fields are masked, not linked: the compiled object leaves them unresolved. This is a partial packet and changes no gate.

| Owner | Windows | Bytes | Raw-equal |
|---|---:|---:|---:|
| assets | 1 | 1083 | 1049 |
| vendored-crates | 1 | 1046 | 966 |

**Checked for each window.** The FDE extent, every byte outside relocation fields, and the data behind every data relocation (the 23-byte key `existing_token_balances` is a .rodata slice; the other two keys are immediates in the body). `offline.log` lists each field.

**Not checked.** Fields that refer to functions are recorded with the address the target selects there; their identity is not proved here. The callee of the TokenGenesis body (0x4131db0, rmp-serde `collect_seq` over the L1Map row iterator) is not part of this packet.

**Observed.** The rmp-serde writer is `Serializer<Vec<u8>>` owning its buffer: the body compares capacity at offset 0 with length at 0x10 and reads the struct-map flag at 0x1b. The struct has three fields written as `user_balances`, `existing_token_balances`, `blacklist_users`. The first two are a map that is either a `VecDeque` of pairs (capacity word not `i64::MIN`) or a `BTreeMap` (niche `i64::MIN`); row strides are 32 bytes for `(User, Wei)` and 16 bytes for `(Token, Wei)`. Both representations are written through a single `collect_seq` over an iterator enum. The third field is a `BTreeSet<User>`.

**Inferred.** `L1Map::serialize` is marked `#[inline]`; without it the rebuilt body is 1004 bytes and does not match (trial not logged here). The type names `TokenGenesis`, `L1Map`, `User`, `Token`, `Wei` follow the deserializer reconstructions already in the repository (src/node115-alt-trading-action-deserialize); the address and wei layouts are our models.

**Negative result.** The twin at 0x2759150 (same length and shape) is not matched by this build: `twin.py` shows 4 differing bytes, two `cmp byte [r15+0x1b], 0` / `je` where the target has `cmp ..., 1` / `jne`, at the struct-map checks of the first two fields. This build does not match it; the module variant in RE-004-i3916-assets-token-genesis-ser-mod does and registers it. Codegen units 256, `#[inline(always)]`, a swapped variant order and a zero-sized `Cell` field gave the same 4 bytes; those trials are not logged in this packet.

**Also matched.** serde_json `Compound<&mut Vec<u8>, PrettyFormatter>::serialize_key::<str>` at 0x1742e90, a dependency instance (vendored-crates) registered under foundation.

## Reproduce

    python3 research/work-items/RE-004-i3908-assets-token-genesis-ser/verify.py            # committed bodies against the target
    python3 research/work-items/RE-004-i3908-assets-token-genesis-ser/verify.py --rebuild  # compile again, require identical bodies
    python3 -m unittest tests.test_assets_token_genesis_ser_115

## Windows

| Extent | Bytes | Owner | Function |
|---|---:|---|---|
| `0x1742e90..0x17432a6` | 1046 | vendored-crates | <serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_key::<str> |
| `0x3bfdb40..0x3bfdf7b` | 1083 | assets | <tokgen::TokenGenesis as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>> |
