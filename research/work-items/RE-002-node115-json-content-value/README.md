# RE-002: serde_json::Value read from serde's buffered content in node #115

- Component ID: vendored crates (serde, serde_json, indexmap, hashbrown)
- Target: artifacts/node/115/hl-node, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Issues: #3929, #11389
- Claim status: observation (code bytes outside relocation fields); names are those of the rebuilt instances
- Scope: three FDE extents, 8,753 bytes. No data, linking or whole-ELF claim. No progress gate is requested.

| Extent | Bytes | Fixed bytes equal | Function |
| --- | ---: | ---: | --- |
| `0x15714a0..0x157238c` | 3,820 | 3,482 | `ContentRefDeserializer<serde_json::Error>::deserialize_any` building a `Value` |
| `0x1572390..0x1572c38` | 2,216 | 2,064 | `ContentRefDeserializer<rmp_serde::decode::Error>::deserialize_any` building a `Value` |
| `0x157e4d0..0x157ef6d` | 2,717 | 2,468 | `ValueVisitor::visit_map` over `MapRefDeserializer<rmp_serde::decode::Error>` |

Unwind records are equal for all three (`tools/unwind_compare_115.py`).

## Observations

- `0x15714a0` calls itself three times and has one outside caller, `0x15e8df0` (474 B), registered as
  `FlatMapDeserializer`. That caller also inserts into a `BTreeMap` at `0x1539eb0`. `0x1572390` and its caller
  `0x15e8fd0` (774 B) are the same pair for the MessagePack error type (`rmp_serde` `custom` at `0x14a9620`).
  So a struct with `#[serde(flatten)] BTreeMap<String, Value>` is read from both JSON and MessagePack.
- Panic Locations name `serde/src/private/de.rs` 2490:21, 2576:21, 2587:21 and `hashbrown-0.15.2`.
- The bodies compare a 30-byte key with `$serde_json::private::RawValue` and call `from_str::<Value>` (`0x15768d0`), and
  they insert through `IndexMap` (`0x1570d50`). This needs the serde_json features `raw_value` and `preserve_order`.

## Reproduce

From the repository root on x86-64 Linux with Rust 1.95.0 and the crates of `harness/probe.lock` already fetched.
Objects are compiled and compared; nothing captured or built is run.

    p=research/work-items/RE-002-node115-json-content-value
    bash $p/build.sh "$w/a"
    python3 -B $p/match.py "$w/a" | diff - $p/offline.log
    python3 -B $p/register.py
    python3 -B tools/byte_window_overlaps.py

`configs.tsv` lists the driver functions and codegen-unit count of each build, `main.py` writes its `main.rs`. All
drivers in `harness/roots` only call public crate APIs. The comparison is `match.py` of
RE-002-node115-hyper-client-objects: exact symbol, equal length, equal bytes outside the object's own relocation
fields, and rejection of a changed byte, a shifted extent and an omitted field. `census.json` has every operand.

## What decided the bytes

- indexmap 2.7.1 and hashbrown 0.15.2. With indexmap 2.15.0 and hashbrown 0.17.2 the best JSON body was 3,842 B.
- One other user of `hashbrown` 0.15.2 with a different row size (`hbi`). Without it LLVM drops the constant layout
  arguments of `RawTableInner::drop_inner_table` and `0x15714a0` is 3,802 B. With it the arguments (8, 16) stay.
- The driver set and unit count, found by a random search over driver subsets and 1 to 16 units. They decide whether
  `visit_map` is inlined. No source or object byte was edited.

The linker turns three initial-exec TLS loads into local-exec immediates (`gottpoff-ie-le`, psABI). They are recorded
per field and accepted only where the target holds exactly those bytes.

## Limits

- Unequal operands: `from_str` and `Error::custom` in `0x15714a0`; `visit_map` and `drop_in_place<Value>` in `0x1572390`;
  `from_str` and one `drop_in_place<Value>` in `0x157e4d0`. These callees have other inlining in that build. Each is
  matched separately in some build, but no single build gives all of them.
- The unit partition of the node is not recovered. serde_json 1.0.152 is one of two releases that fit elsewhere.
- Open: `0x157d160` (4,967 B), `Value::deserialize` for the JSON string reader. The best build differs in inlining.
