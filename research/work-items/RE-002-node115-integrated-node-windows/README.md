# RE-002: 32 #115 functions that the linked `hl-node` reproduces and no window covered

- Components: foundation (library code), node-runtime, info-api. Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source: `src/hl-node` at commit `f6cb654a5`, rustc 1.95.0 (`59807616e`), LLD 22.1.2.
- Claim status: observation. No gate changes.

[The measurement of the linked executable](../RE-002-node115-integrated-node-linked-bodies/README.md) found #115
functions without a registered window. 32 of them (12,779 bytes) are registered here in
`research/byte-windows/integrated-node.json`.

| Code | Windows | Bytes |
| --- | ---: | ---: |
| `core::slice::sort` functions | 28 | 11,551 |
| Field visitor of the gossip config file, `visit_bytes` (`0x5473200`) | 1 | 810 |
| Field visitor of the `FileSnapshot` info request, `visit_str` (`0x21d3670`) | 1 | 223 |
| `Display` for a reference (`0x5c3ed40`) | 1 | 137 |
| `Debug` of `arrayvec::CapacityError` (`0x5c45d20`) | 1 | 58 |

Only the two visitors count as first-party code. Serde derives generate both from types in `src/node-runtime` and
`src/hl-node`.

## What was accepted

- The body equals a complete #115 FDE outside the relocation fields that the linker recorded (`--emit-relocs`).
- Its callees, imports and the start of its constants correspond, by the rules of the measurement packet.
- It has at least 32 bytes. Several hundred shorter functions match as well, down to a single `ret`. Those say
  nothing about the source and are left out.

A further group equals #115 outside address operands but has a reference that does not correspond, for example
`0x4256050` (4,662 bytes, stable quicksort). They are leads, not windows.

Limits: the source type behind a sort function is not identified. The #115 function may sort another type with
the same size and comparison. Exception tables were not compared.

Four builds were searched: the release profile (17 windows), and the same source with ThinLTO and 16 units,
ThinLTO and one unit, and fat LTO, which added none. `build` in [records.json](records.json) names the first
that matched.

## Reproduce

```sh
export CARGO_HOME=$(mktemp -d) RUSTFLAGS=-Clink-arg=-Wl,--emit-relocs
build() { CARGO_TARGET_DIR=$PWD/work/$1 cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release; }
build er-rel
CARGO_PROFILE_RELEASE_LTO=thin build er-thin16
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
CARGO_PROFILE_RELEASE_LTO=thin build er-thin1
CARGO_PROFILE_RELEASE_LTO=fat build er-fat1
q=research/work-items/RE-002-node115-integrated-node-windows
python3 $q/windows.py      # check the records against #115
python3 $q/windows.py --build release=work/er-rel/release/hl-node thin-16=work/er-thin16/release/hl-node \
  thin-1=work/er-thin1/release/hl-node fat-1=work/er-fat1/release/hl-node
python3 -m unittest tests.test_integrated_node_windows_115
```

The test changes a rebuilt byte outside the relocation fields, an address and a relocation record, and each change is
rejected. Nothing here runs the captured node.
