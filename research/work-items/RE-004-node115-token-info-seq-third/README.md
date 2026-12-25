# TokenInfo reader over a byte sequence, third copy (0x47dc830)

- Component: assets; dependencies: none. Issues: #3908, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a2dc1f6f4a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (3,494 bytes, 3,229 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x47dc830` | 3,494 | main | `<rd::trackers::_::<impl serde_core::de::Deserialize for rd::trackers::TokenInfo>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq` |

Builds: `main` is `harness/Cargo.toml`, target `rdb`, units as in its profile.

The derived `visit_seq` of the 13-field token record, 3,494 bytes, called from the MessagePack `any_inner` instance 0x4b11390 when the record arrives as a byte string. Each element of such a sequence is one byte, so most fields end in the "invalid type" error.

Observed: the string `struct TokenInfo with 13 elements`, eleven `invalid_length` calls, the order of the element readers, and the drop order of the fields already read. The registered copies 0x2f89c10 and 0x1805380 (3,317 bytes, RE-004-node115-token-info-rmp-decoders) call `visit_u8` of the sixth field's visitor; this copy has that body in place, which moves the stack slots and adds one error path.

The types are those of RE-004-node115-token-info-rmp-decoders, the library harness is that of RE-002-node115-pair-readers-value-unit. Its rule holds here too: the reader of `Token` (the deploy fee's token, sixth field) is inlined because the module of `Token` shares a codegen unit with `serde_core::de::value` and not with `rmp_serde::decode`.

Inferred: all type and field names except those in the node's strings.

Build devices: 7 codegen units for the library crate `rd`; filler functions in four modules (features `w_root`, `w_exch`, `w_votes`, `w_trk`) that keep those modules in units of their own; four further readers (features `p1`, `p4`, `p5`, `p6`). They are no claim about the node's source.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 21 referenced symbols: 18 equal body; 1 static or table; 1 different body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::BTreeMap<K,V,A> as core::ops::drop::Drop>::drop` | `0x5242510` | alloc (rustc-1.95.0-sysroot) _ZN99_$LT$alloc..collections..btree..map..BTreeMap$ (RE-002-node115-hashbrown-collections-drop-link) | different body: 845 bytes built, 139 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_core/src/de/value.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-token-info-seq-third/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-token-info-seq-third/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
