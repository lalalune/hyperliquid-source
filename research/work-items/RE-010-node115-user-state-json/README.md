# JSON readers of UserState, the value of the Exchange table Locus.ust, both copies (0x1e7f640, 0x40630d0)

- Component: exchange; dependencies: none. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `829fe075bd`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (8,438 bytes, 7,813 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1e7f640` | 4,188 | first | `JSON reader of UserState (Locus.ust value), first copy: serde_json 1.0.152 deserialize_struct with the derived visitor (10 fields)` |
| `0x40630d0` | 4,250 | second | `JSON reader of UserState (Locus.ust value), second copy: serde_json 1.0.152 deserialize_struct with the derived visitor (10 fields)` |

Builds: `first` is `harness/Cargo.toml`, 8 units; `second` is `harness/Cargo.toml`, 8 units, flags `['--cfg=second_copy']`.

`UserState` is the 64-byte value of `Locus.ust` (key: a 20-byte account). Both functions are serde_json 1.0.152's `Deserializer<StrRead>::deserialize_struct` with the derived visitor inlined, one copy per reader crate of the node. They are reached from the pair readers 0x1dcfff0 and 0x3f726a0.

Observed in the node code (key order = order of the jump table; offsets from the final stores):

| key | offset | reader | when the key is absent |
| --- | ---: | --- | --- |
| `ln` | 0 | u64 | 0 |
| `R` | 8 | usize | 0 |
| `C` | 16 | i64 | 0 |
| `P` | 24 | i64 | 0 |
| `t` | 48 | chrono `NaiveDateTime` text | 1970-01-01 (0xf6401a, 0, 0) |
| `no` | 32 | usize | 0 |
| `f` | 62 | bool | false |
| `r` | 40 | usize | 0 |
| `a` | 60 | five-variant enum | variant 0 |
| `s` | 61 | optional bool | none |

Unknown keys are skipped, a repeated key is an error. The meaning of the short keys is not known; the Rust types are inferred from the readers that are called.

Two earlier packets (RE-001-node115-l1-ust-row, RE-002-node115-vendored-p05-ust-row-first) had the same length and eight different stack displacements: the slots of the presence flags of `C` and `no` were exchanged. The cause was their stand-in for the time type. With chrono 0.4.38's own `NaiveDateTime` the compiler creates one more temporary, promotes the other locals in another order, and the live range of the flag of `no` becomes one instruction shorter; then the slots are those of the node. Field types, newtypes and default functions had no influence.

Build devices: the records `One`, `Two`, `Three` are only further users of the value readers, so that those stay functions. Build `second` adds a `std::io::Read` type that owns an `io::Error` (`--cfg=second_copy`): with a second user of its drop, `drop_in_place::<io::Error>` stays a call, as in 0x40630d0. Every unit count from 2 to 16 gives the same code. The hexadecimal reader of the account key is a stand-in and is not compared.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 54 referenced symbols: 47 equal body; 5 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<re_010_node115_user_state_json::ust::UserAbstraction as serde_core::de::Deserialize>::des` | `0x2416260` | Deserialize for UserAbstraction (RE-010-alt-action-deserializers) | different body: 743 bytes built, 718 in the node |
| `<re_010_node115_user_state_json::ust::UserAbstraction as serde_core::de::Deserialize>::des` | `0x3c2a060` | Deserialize for UserAbstraction (RE-010-alt-action-deserializers) | different body: 743 bytes built, 718 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x3ef1a90` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-user-state-json/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-user-state-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
