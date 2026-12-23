# JSON reader of SettledOutcomeHistory, copy 0x1e8c2c0

- Component: exchange; dependencies: none. Issues: #3919.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `9d359babfa`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (10,509 bytes, 9,780 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1e8c2c0` | 10,509 | main-u6 | `JSON reader of SettledOutcomeHistory, first band: deserialize_struct with the derived visitor inlined` |

Builds: `main-u6` is `harness/Cargo.toml`, 6 units.

Question: the node has two JSON readers of `struct SettledOutcomeHistory with 5 elements`. The copy at 0x4032e70 was rebuilt by RE-001-node115-foundation-p07-json-second-band-b. The copy at 0x1e8c2c0 (10,509 bytes) was not. What separates them?

**Observed in the node.** The function reads one record from a JSON object or a JSON array (`serde_json` string reader). The keys are `sots`, `sotq`, `sqts`, `sqp` and `sqpq`; a repeated key, an absent key and a short array are errors, unknown keys are skipped. It is called from 0x1d72900 (next list element) and from the reader 0x1eeeca0. After an error the rows of the first map (192 bytes each, freed as in 0x1da4730) are dropped by calls to 0x23248a0 that the exception table does not cover (offsets 0xbf3, 0x1056 and 0x19ac): the compiler knew that this drop cannot unwind. The calls to 0x23257d0, the drop of the 96-byte rows of the third map, do have landing pads (0xaca and 0x1b4b).

**What made it match.** The record is read in a small crate of its own (`solo` in `harness/b/src/main.rs`) at 6 codegen units; 1, 2, 3, 4, 5, 8, 12 and 16 units give other bodies (10,558 bytes at 2 and 5 units, 10,769 at 3). Which drops are known not to unwind before the link depends on the functions that share a unit; the bodies at the other counts were not taken apart. It is the device of RE-010-node115-outcome-tracker-json-first, whose harness is copied here; that packet has it from the MIT harness of RE-008-fam-a-order-decoders.

**Inferred.** The meaning of the short keys (settled outcome to specification, settled outcome to question, settled question to specification, two queues of pending settlements) and all type names. Second crate and unit count are build devices, found by comparison, and say nothing about the node's own crates.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 34 referenced symbols: 29 equal body; 2 different body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`, `serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-settled-history-json-first/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-settled-history-json-first/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
