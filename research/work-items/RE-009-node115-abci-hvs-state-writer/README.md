# State file writer of the record with the fields hvs, a and b

- Component: foundation; dependencies: none. Issues: #3906, #3923.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `299d28d574`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,542 bytes, 1,407 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x50de520` | 1,542 | writer | `fu::write_value::<node115_abci_hvs_state_writer::record::Record>` |

Builds: `writer` is `harness/Cargo.toml`, 4 units, flags `['--cfg', 'w1', '--cfg', 'w2', '--cfg', 'w3', '--cfg', 'r1', '--cfg', 'r2', '--cfg', 'r3', '--cfg', 'o1', '--cfg', 'call', '--cfg', 'act', '--cfg', 'actw', '--cfg', 'actl', '--cfg', 'maps', '--cfg', 'seq2', '--cfg', 'text', '--cfg', 'reserve', '--cfg', 'num', '--cfg', 'wide']`.

### What the function does

0x50de520 (1,542 bytes) writes one value to a file, as MessagePack or as indented JSON. Callers: 0x5942c00 (start-up write of the data cache) and 0x4e4cbb0. It does nothing for the path `/dev/null`. The extension decides the format: `rmp` (compared without regard to case) calls the MessagePack writer 0x50da6c0 (1,731 bytes, still open); every other path gets JSON with two spaces of indentation, written in place. Then it prepares the parent directory (0x15020f0) and writes the bytes (0x15024a0). A MessagePack error is wrapped with the text of the `savep` helper (0x50df400), a JSON error with that of 0x50df4c0.

### Observed and inferred

Observed: the field names `hvs`, `a`, `b` in this order (one string in .rodata, lengths 3, 1, 1); `hvs` at +0x30, `a` at +0x00, `b` at +0x18; `hvs` is written by 0x50a44d0, the `serde_json::Value` writer (array elements are 72 bytes apart; RE-008-node115-pretty-state-writers shows map entries of 0x68 bytes, so the map keeps insertion order); `a` and `b` go to the same list writer 0x50472b0, which calls the signature writer 0x53d7610 for each row and is also used by the multi-signature action 0x4d92560. Inferred: `a` and `b` are vectors of signatures; the name of the record and the meaning of the letters are not known. The row type of the harness (two 32-byte words and a number) is a stand-in: only the call of the list writer is compared here.

### What decided the match

* The result of the `Value` writer is not tested in the node, the results of the list writer are. LLVM can drop that test only when the `Value` writer, which always returns success into a byte vector, is defined in the same codegen unit as this function.
* The list writer takes (writer, &Vec), so it has a caller in another unit; without one its arguments become (writer, pointer, length).
* The case-insensitive comparison of the extension is a call, so its copy is in another unit.

### Build devices

4 units. Fillers of `black_box` statements (cfg `w*`, `r*`, `o1`, `actw`) are methods of `Vec<Mark>`, `rmp_serde::encode::Error` and `OsStr`, because a method goes into the unit of its self type: they keep these three units apart from the writer. A caller of the list writer sits in the `OsStr` unit (cfg `call`). Further users (cfg `act`, `actl`, `maps`, `seq2`, `text`, `reserve`, `num`, `wide`) keep the shared helpers out of line. `fu` is a crate of the harness with stand-in bodies for 0x15020f0 and 0x15024a0. None of this is a claim about the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 7 equal body; 7 different body; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<serde_json::value::Value as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser` | `0x50a44d0` | <serde_json::value::Value as serde_core::ser::Serialize>::serialize::<&mut serde (RE-008-node115-pretty-state-writers) | different body: 2671 bytes built, 2727 in the node |
| `<node115_abci_hvs_state_writer::record::Record as serde_core::ser::Serialize>::serialize::` | `0x50da6c0` | nothing | different body: 2768 bytes built, 1731 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x50472b0` | Serializer generic instantiated for an Action payload (_ZN10serde_core3ser10Seri (RE-010-i3912-action-wire-relocations-wave3) | different body: 1530 bytes built, 824 in the node |
| `fu::write_value::<alloc::collections::btree::map::BTreeMap<alloc::string::String, u64>>::{` | `0x50df4c0` | transport rateconfig file helper twin (RE-012-i3911-transport-fp-relocations-wave5) | different body: 191 bytes built, 198 in the node |
| `fu::write_value::<alloc::collections::btree::map::BTreeMap<alloc::string::String, u64>>::{` | `0x50df400` | ABCI state writer rmp_serde map_err closure savep (RE-009-i3923-abci-relocations-wave2-115) | different body: 175 bytes built, 182 in the node |
| `fu::write_bytes` | `0x15024a0` | Write bytes to a temporary file and move it to the destination (RE-009-node115-agy-storage-relocation-fields) | different body: 33 bytes built, 561 in the node |
| `fu::ensure_parent` | `0x15020f0` | Checkpoint and hub parent directory preparation (RE-009-i3910-storage-relocations-wave4) | different body: 399 bytes built, 210 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-abci-hvs-state-writer/harness/Cargo.toml
python3 -B research/work-items/RE-009-node115-abci-hvs-state-writer/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
