# RE-004 node 115: TokenGenesis rmp serializer, second copy (0x2759150)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component assets (issue 3908), found by the risk lane (issue 3916).
Crate: `src/node115-assets-token-genesis-ser-mod`, rustc 1.95.0, ThinLTO, 16 codegen units, dependencies from the repository vendored sources.

## Result

1 complete FDE, 1083 bytes at `0x2759150..0x275958b`: every byte outside relocation fields is equal (1039 raw-equal bytes, 44 bytes in relocation fields). The relocation fields are masked, not linked: the compiled object leaves them unresolved. This is a partial packet and changes no gate.

**Checked.** The FDE extent, every byte outside relocation fields, and the data behind the one data relocation (the 23-byte key `existing_token_balances`). `offline.log` lists each field.

**Not checked.** Function fields are recorded with the address the target selects (`collect_seq` at 0x2268590, 0x22384b0, 0x2228ba0); their identity is not proved here.

**Observed.** The same source as RE-004-i3908-assets-token-genesis-ser (which matches the other copy at 0x3bfdb40) compiles to this copy when `L1Map` and its `Serialize` impl sit in their own module (`tokgen::l1m`) without `#[inline]`: the struct-map checks of the two `L1Map` fields then compile to `cmp byte [r15+0x1b], 1` / `jne` as in the target. With `#[inline]` and the type in the same module they compile to `cmp ..., 0` / `je`, the form of 0x3bfdb40.

**Inferred.** The two copies in node 115 come from two compilation contexts in which the map serializer is inlined at different stages (before ThinLTO for 0x3bfdb40, during it for 0x2759150). The callees differ too (0x4131db0 for the other copy, 0x2268590 here). Which crates they are is not known.

**Negative control.** `twin.py` compares this body with 0x3bfdb40: 4 differing bytes, exactly the two flag tests above. That copy stays credited to the other packet.

## Reproduce

    python3 research/work-items/RE-004-i3916-assets-token-genesis-ser-mod/verify.py
    python3 research/work-items/RE-004-i3916-assets-token-genesis-ser-mod/verify.py --rebuild
    python3 research/work-items/RE-004-i3916-assets-token-genesis-ser-mod/twin.py
    python3 -m unittest tests.test_assets_token_genesis_ser_mod_115

## Windows

| Extent | Bytes | Owner | Function |
|---|---:|---|---|
| `0x2759150..0x275958b` | 1083 | assets | <tokgen::TokenGenesis as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>> |
