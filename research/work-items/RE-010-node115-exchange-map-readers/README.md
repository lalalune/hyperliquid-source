# RE-010 #3919: map readers of Exchange

- Component: exchange; dependencies: none. Issues: #3919.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** Four complete functions of the node (261,291 bytes, 251,047 equal without masking) equal functions that rustc 1.95.0 emits
for the harness in this packet. Its source is independent code; type and function names in it are descriptive.

| Node function | Bytes | Build | Function |
| --- | ---: | --- | --- |
| `0x1850600` | 60,709 | first | derived `visit_map` of the `Exchange` reader, `rmp_serde` 1.3.0 |
| `0x4827e70` | 60,709 | first | the same compiled body, second address with its own callees |
| `0x2fd7260` | 62,530 | second | the same source, other drops inlined |
| `0x1d7f620` | 77,343 | first_json | derived `visit_map` of the `Exchange` reader, `serde_json` 1.0.152, `StrRead` |

`Exchange` has 59 fields. The readers take a map, match every key, refuse a repeated field, skip unknown keys, and then
fill or refuse the fields that were absent. The sequence readers of the same type are in
[RE-010-node115-exchange-readers](../RE-010-node115-exchange-readers/).

## Observed in the node

* Defaults of absent fields: `hil` is mode 2, no half life, slippage 0.0 and 1,000 depositors; `lvt` is the date word 0xf6401a with
  time 0 (1970-01-01T00:00:00).
* The two bodies differ in which map drops are a loop over `IntoIter::dying_next` in the reader and which are a call.
* The second body calls the drop of `std::io::Error` that takes an address (0x3025e80), the first the one that takes the value.
* The JSON reader holds panic locations in `serde_json` `src/read.rs` at line 570. That is the line in 1.0.152; the same statement is at
  line 597 in 1.0.154.
* The stores of the defaults `hil` and `lvt` come in descending order of their place in the value.

## What made them match

* A map drop is inlined in the reader when the map also has a by-value consumer, because the shared body of the drop then has one
  caller less. `exchange::run` lists these consumers. Features `wa` and `wb` select the set of the first and the second body.
* `btree::map` and `btree::navigate` must be compiled in one codegen unit, and `vec_deque` and `raw_vec` each in another unit. Of the
  unit counts tried for the library crate, 14 with feature `others` gives this.
* The drops of the stand-in types can unwind, as drops of the node's types can. Without that the cleanup code disappears.
* The order of the default stores shows when the default function is inlined. Inlining by the MIR inliner or after the link gives
  the reverse order; inlining by LLVM before the link gives the order of the node. `no_hil` and `missing::unix_epoch` therefore
  convert their constants with checked conversions, which exceed the cost limit of the MIR inliner and fold away later.
* The JSON reader needs `reserve_accumulators` as the bare map (feature `bare_reserves`). With the newtype that the MessagePack
  builds use, instructions and length agree but stack slots differ. A newtype with `#[serde(transparent)]` was tried too: normalised
  instructions agree in 0x1850600 and 0x1d7f620, and seven instructions of the latter use other stack slots. So the declaration in
  the node is not settled.

These are build devices, found by comparison. They reproduce what the node shows and say nothing about which code of the node has the
same effect. The harness is a copy of the MIT harness of
[RE-010-node115-outcome-tracker-json-first](../RE-010-node115-outcome-tracker-json-first/), extended by `Exchange`.

## Inferred

* Rust names and types. The names of records and fields come from strings of the node; other names are descriptive.
* `HyperEvmStandIn`, `OhStandIn` and `unread_4278` stand for types that are not reconstructed here. They have the size, alignment,
  unused values and drop behaviour that the reader depends on.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is
resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string
slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings of each function,
`records.json` every field. One instruction loads the thread-local offset from a slot in the object and as a constant in the node;
this is the linker relaxation that `tools/byte_progress.py` checks byte for byte.

Of the 415 bindings of symbols to node addresses: 293 equal body, 99 different body, 16 same length with other bytes, 5 static or
table, 1 import, 1 not compiled by this harness. The basis is stated per symbol in `records.json`, `referents`. "Equal body" means that the harness
compiles the callee too and it equals the node function outside its own fields. The others are tied to the node only by their place in
the caller: their harness types are layout stand-ins, or the unit count splits them differently.

`verify.py` is the verifier of the packet named above. It has one new option, compiler flags for every crate of a build.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The second JSON map reader (0x3efb050, 77,663 bytes) is not equal yet and is not claimed. With the library crate in 4 units and
  features `json exchange others wb` its length, calls and instructions agree, but two stack buffers of 4,328 and 3,000 bytes are in
  exchanged order, which changes 2,296 bytes. LLVM orders them by uses per byte: the build has 685 and 470 uses at that point, and
  475 uses of the smaller one would give the order of the node. The source difference behind it is unknown.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0. All crates are in the repository; no registry is used.

```sh
CARGO_HOME=$(mktemp -d) python3 -B research/work-items/RE-010-node115-exchange-map-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
