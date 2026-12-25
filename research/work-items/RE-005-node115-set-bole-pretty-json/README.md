# action-wire: indented JSON writer of the borrow and lending settings, second copy in the node

- Component: action-wire; dependencies: none. Issues: #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e9c393ea16`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,985 bytes, 1,651 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x28e4b90` | 1,985 | main | `SetBole pretty JSON Serialize, second copy (texts passed by reference)` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

## What the function does

`0x28e4b90` writes one setting of the borrow and lending pool (an enum with 18 arms, tag at +0) as indented JSON. Its callers are the tagged writer `0x2628780` and the variant writer `0x2832880` of a vote. RE-005-i3912-set-bole-pretty matched the first copy, `0x53abbf0`. The two differ in one place: for the arm `f`, a text, the first copy passes pointer and length to the variant writer, this one passes a reference to the string (`add rbx, 8`, call of `0x2837720`).

## What decided the match

- LLVM turns a reference argument into the values behind it only for a function that is local to its codegen unit. The variant writer is `#[inline]` in serde_json, so each unit has a local copy. If link-time optimization imports a small caller of that copy into another unit, the copy has to be exported, and the argument stays a reference. In the node `0x2837720` has two more callers, the vote writer `0x28f20d0` and the retracement writer `0x2915860`. In the harness the function `title` plays that part. With it `0x28e4b90` is equal at 5, 7, 10, 12, 14 and 16 units; at 6 and 8 units nothing is imported and the build gives the first copy, `0x53abbf0`, instead.
- The four optional limits of the arm `rl` (`pmdl`, `pmln`, `ubgln`, `ubuln`) go through `0x2945700`, the five optional numbers of the arms `r` and `btp` through `0x2945480`. The code of both is the same, so the two groups have different types. The harness gives the limits a newtype.

## Build devices

- `title` in `bole.rs` and `titled` in `main.rs`: the imported caller described above.
- `Additional` and the roots in `main.rs` are more users of the shared number, text and field writers. They come from RE-005-i3912-set-bole-pretty and RE-002-i3929-p12-vote-action-pretty-json.
- Sixteen codegen units, the default. The fillers `weigh` are optional (`--cfg`) and off.

## Names

Keys are strings of the node; the names of types and of the arms are descriptive.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 21 referenced symbols: 18 equal body; 3 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x2834a20` | exact copy of node115-aw-vote-word-532a800; every callee and data referent is eq (RE-001-node115-exact-copy-registration) | different body: 884 bytes built, 993 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x259c4e0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-deps-wave-serde) | different body: 232 bytes built, 354 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x258e550` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-json-map-entry-integers-link) | different body: 251 bytes built, 258 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-set-bole-pretty-json/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-set-bole-pretty-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
