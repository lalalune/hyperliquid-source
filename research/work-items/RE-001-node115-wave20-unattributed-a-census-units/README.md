# RE-001 #11389 #3929: functions of node #115 from the wave20-unattributed-a-census harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `309a6e1892`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,630 bytes, 2,497 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4abc7c0` | 2,630 | hl_node115_rmp_opaq_bin-u2 | `rmp_serde::decode::Deserializer<R,C>::any_inner` |

Builds: `hl_node115_rmp_opaq_bin-u2` is [RE-001-node115-wave20-unattributed-a-census](../RE-001-node115-wave20-unattributed-a-census/) `harness/rmp_opaq/Cargo.toml`, target `hl_node115_rmp_opaq_bin`, its own crates at 2 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 11 equal body; 3 different body; 1 static or table; 1 same length. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<serde_core::de::impls::<impl serde_core::de::Deserialize for alloc::collections::btree::s` | `0x4820240` | serde_core (1.0.229) _ZN207_$LT$serde_core..de..impls..$LT$impl$u20$serde_core.. (RE-002-node115-thinlto-external-slots-link) | different body: 434 bytes built, 538 in the node |
| `alloc::collections::btree::map::BTreeMap<K,V,A>::insert` | `0x51d3a70` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 2447 bytes built, 547 in the node |
| `<alloc::collections::btree::map::BTreeMap<K,V,A> as core::ops::drop::Drop>::drop` | `0x5247710` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-containers-link) | same length, 18 fixed bytes differ |
| `rmp_serde::decode::Deserializer<R,C>::any_inner` | `0x4b52570` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-011-alt-evm-decoders) | different body: 2199 bytes built, 2055 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/decode.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-wave20-unattributed-a-census/harness/rmp_opaq/Cargo.toml
python3 -B research/work-items/RE-001-node115-wave20-unattributed-a-census-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
