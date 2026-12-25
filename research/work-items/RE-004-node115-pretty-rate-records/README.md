# Pretty JSON writers of the daily fee rates and of the priority-rate delays

- Component: fees, orderbook; dependencies: none. Issues: #3913, #3915, #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e32e8bb9c3`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (2,899 bytes, 2,646 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x28b87e0` | 1,207 | day | `<pretty_rate_records::fees::DayParent as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_jso` |
| `0x3c1d830` | 1,079 | daylow | `<pretty_rate_records::fees::DayParent as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_jso` |
| `0x547a100` | 613 | delay | `<pretty_rate_records::exch::PriorityRateDelayParams as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<` |

Builds: `day` is `harness/Cargo.toml`, 16 units, flags `['--cfg=m0']`; `daylow` is `harness/Cargo.toml`, 16 units, flags `['--cfg=k0', '--cfg=k1', '--cfg=k2', '--cfg=d0', '--cfg=d1', '--cfg=d2', '--cfg=d3', '--cfg=d4', '--cfg=d5', '--cfg=d6', '--cfg=d7', '--cfg=z0']`; `delay` is `harness/Cargo.toml`, 4 units, flags `['--cfg=d0', '--cfg=d6', '--cfg=k0', '--cfg=k1', '--cfg=k2', '--cfg=p1']`.

Three `Serialize` implementations for `serde_json`'s pretty printer over a byte vector, each a copy of a function that another packet matched:

| Function | Record | Matched copy | What differs from that copy |
| --- | --- | --- | --- |
| `0x28b87e0` | rates of a day: `r` four rates, `b` fraction, `t` rates with a date, `s` float; each skipped when zero or absent | `0x5499f70` | the result of the writer `0x2762880` for `b` is tested |
| `0x3c1d830` | the same record | `0x5499f70` | `b` is written by the map-entry function for floats, `0x4643ed0`, which also writes `s` |
| `0x547a100` | delays of the priority rate: `d`, `D`, `r`, `b`, `a`, `A`, all written | `0x2badf50` | the result of the writer `0x5495080` for `d` and `D` is not tested |

Writing a float into a vector cannot fail. The compiler knows this only when the writer is in the same codegen unit as its caller, so the test of the result
shows whether the two were compiled together: not for `0x28b87e0`, together for `0x547a100` and `0x5499f70`.

Observed: bytes, key texts, field offsets, skip tests, call targets, and the panic locations of serde_json 1.0.154. Inferred: record and field names (from the
two packets above). `0x3c1d830` passes the dated rates on by reference and never looks at the date, so its build (`daylow`) uses a stand-in for chrono's
`NaiveDate` with the same size and niche (part `z0`); the other builds use chrono 0.4.38.

Build devices, partly found by `hlm search`: 16 units with the fraction type in a module of its own (part `m0`) for `0x28b87e0`; 16 units with the other records
`d0` to `d7` and further callers `k0` to `k2` for `0x3c1d830`; 4 units with the parts `d0 d6 k0 k1 k2 p1` for `0x547a100`, where `p1` leaves out the direct
caller of the priority-rate tracker. They only move code between units and say nothing about the node's source.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 23 referenced symbols: 14 equal body; 8 different body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<pretty_rate_records::frac::Frac as serde_core::ser::Serialize>::serialize::<&mut serde_js` | `0x2762880` | evm-rpc node115-dep-i3922-evm-rpc-serde-json-f64-2762880 (RE-011-i3922-evm-rpc-serde-json-f64-raw-equal-115) | different body: 226 bytes built, 230 in the node |
| `<pretty_rate_records::time::Duration as serde_core::ser::Serialize>::serialize::<&mut serd` | `0x5495080` | evm-rpc node115-dep-i3922-evm-rpc-serde-json-f64-5495080 (RE-011-i3922-evm-rpc-serde-json-f64-raw-equal-115) | different body: 226 bytes built, 230 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x465f420` | same compiled body as node115-fees-day-pretty-50793a0, but 1 of 7 callee/data re (RE-001-node115-exact-copy-registration) | different body: 576 bytes built, 229 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4667920` | exact copy of node115-fees-day-pretty-5078020; every callee and data referent is (RE-001-node115-exact-copy-registration) | different body: 510 bytes built, 169 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4643ed0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-serde-json-zmij-link) | different body: 484 bytes built, 390 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x25a16e0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry [serde_json 1 (RE-002-node115-serde-json-zmij-link) | different body: 389 bytes built, 390 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4643ed0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-serde-json-zmij-link) | different body: 713 bytes built, 390 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x509f0d0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-serde-json-zmij-link) | different body: 389 bytes built, 390 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-pretty-rate-records/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-pretty-rate-records/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
