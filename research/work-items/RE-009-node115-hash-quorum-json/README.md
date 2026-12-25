# JSON readers of a quorum of signatures over a hash

- Component: abci; dependencies: none. Issues: #3923, #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b2975835b2`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (10,372 bytes, 9,639 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1e452a0` | 5,186 | main | `JSON reader of HashHardQuorum (serde_json StrRead, array or object), one of two copies` |
| `0x1f6eaf0` | 5,186 | main | `JSON reader of HashHardQuorum (serde_json StrRead, array or object), one of two copies` |

Builds: `main` is `harness/Cargo.toml`, 5 units, flags `['--cfg=g0', '--cfg=g1']`.

Observed: 0x1e452a0 and 0x1f6eaf0 (5,186 bytes each) read `struct HashHardQuorum with 3 elements` from JSON text (serde_json, `StrRead`), as an array or an object. The code of both is the same outside relocation fields. The three fields are required: a hash (0x1e3e180), a sorted map read through 0x2d65060 and a sorted map read through 0x2d714a0. The keys are read by 0x1d6d330, which both functions call and which accepts a short and a long name for each field (RE-009-node115-abci-tracker-json). A repeated field and a missing field are errors.
Inferred: the names of the types. The record is generic over the hash type; the harness uses the two hash types of the tracker (`AbciDigest`, `L1Hash`). Which address belongs to which hash type is not claimed.
Harness: crates `l` (`fam_a_decode`, record types) and `u` (integer) are copies from this project (the files of RE-001-node115-second-band-removal-set; only the long names of the three fields are added). The final crate reads the records. All other crates come from crates.io.
Build devices, none of which says anything about the build of the node:
- Five codegen units with two large filler modules (`g0`, `g1`), which take units of their own; the rest is merged.
- Further users: pairs and trackers of the records, one of the two maps alone, a by-value walk over a tree with the rows of the other map, the records of the priority tracker and the delayed actions.
- The addresses of the two readers and of one drop taken once (`address`, `dropper`), so that the readers return their result pointer.
The set of users came out of a search and is not reduced.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the types of the other users.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 26 referenced symbols: 19 equal body; 4 different body; 1 same length; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<fam_a_decode::L1Map<fam_a_decode::CValidator, fam_a_decode::Signature> as serde_core::de:` | `0x2d714a0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2514 bytes built, 1739 in the node |
| `<fam_a_decode::L1Map<fam_a_decode::H160, fam_a_decode::Signature> as serde_core::de::Deser` | `0x2d65060` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-node115-foundation-small-map-json-wave4) | different body: 2563 bytes built, 1736 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<alloc::collections::btree::map::IntoIter<fam_a_decode::CValidator, fam_a_decode::Signatur` | `0x2448aa0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 922 bytes built, 938 in the node |
| `<alloc::collections::btree::map::BTreeMap<fam_a_decode::H160, fam_a_decode::Signature> as ` | `0x2478910` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-containers-link) | same length, 14 fixed bytes differ |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-hash-quorum-json/harness/Cargo.toml
python3 -B research/work-items/RE-009-node115-hash-quorum-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
