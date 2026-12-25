# JSON reader of the open orders of one user, second copy

- Component: orderbook; dependencies: none. Issues: #3915, #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `5507a66e53`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (3,300 bytes, 3,002 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x401a090` | 3,300 | main | `JSON reader of UserData (serde_json StrRead, array or object), second copy` |

Builds: `main` is `harness/Cargo.toml`, 5 units, flags `['--cfg=g0', '--cfg=g1']`.

Observed: 0x401a090 (3,300 bytes) reads `struct UserData with 2 elements` from JSON text (serde_json, `StrRead`), as an array or an object. The two fields have defaults: a map read through 0x3fcdd60 (a sequence of pairs that becomes an insertion-ordered hash map) and a quantity read through 0x46a6d80. It is the second copy of 0x1e94860 (RE-001-node115-userdata-json-p02) and differs in inlining: the random keys of an empty hash table are set up in place, twice (0x5c9fd80, thread-local state), and the drop of the serde_json error code is open around the drop of `io::Error` (0x3f38b20).
Inferred: the names of the types behind the short keys `a` and `e`.
Harness: crates `l` (`fam_a_decode`, record types) and `u` (integer) are copies from this project (the files of RE-001-node115-second-band-removal-set; only the order of the two fields of `UserData` is changed, as in RE-001-node115-userdata-json-p02). The final crate reads this record. All other crates come from crates.io.
Build devices, none of which says anything about the build of the node:
- Five codegen units with two large filler modules (`g0`, `g1`) and a small one (`f1`). The fillers take units of their own; the rest is merged, so that the reader shares a unit with `RandomState::new` and its lazy thread-local state is opened.
- Further users: another hash map by value and the record of the delayed actions.
- Two users of the drop of `io::Error` in the module of the deserializer (`KeepIoDrop`), and the address of the reader taken once (`address`), so that it returns its result pointer.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the types of the other users.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 25 referenced symbols: 17 equal body; 4 different body; 3 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<fam_a_decode::Ntl as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Des` | `0x46a6d80` | exact copy of node115-l1-quantity-json-46a7390; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 1626 bytes built, 1550 in the node |
| `<core::marker::PhantomData<fam_a_decode::exch::SeqMap<fam_a_decode::exch::Perp, fam_a_deco` | `0x3fcdd60` | <&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserial (RE-010-alt-trading-state-json-decoders) | different body: 3655 bytes built, 776 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x3ef1a90` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`, `serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-user-data-json/harness/Cargo.toml
python3 -B research/work-items/RE-006-node115-user-data-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
