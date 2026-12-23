# RE-002 #11389 (vendored-crates-p20): drop of vec::IntoIter<(B256, alloy_genesis::GenesisAccount)>

Status: **1 new window (0x5bd5080, 274 B, equal outside relocation fields, 247/274 raw-equal); the element drop
0x5bd4dc0 (107 B, 93 raw-equal) is already registered (node115-p08-small-drops-5bd4dc0) and is kept as evidence only.**
alloc/core drop glue instantiated for a published-crate type: registered with dependency `vendored-crates` under
component `foundation`; no first-party credit and no gate change.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the harness is compiled, never run.
Addresses are linked ELF virtual addresses, ends exclusive. Raw commands and outputs: [offline.log](offline.log).

## Observations (offline.log)

- 0x5bd5080..0x5bd5192 (one FDE) walks the remaining elements of a vec::IntoIter with a 0xb8 (184-byte) stride. For
  each element it calls a `bytes::Bytes` vtable drop (slot 0x20) for the field ending 0x48 bytes before the next
  element and, when the word 0x88 before the next element is nonzero, calls 0x5bd2ab0 (registered BTreeMap drop).
  It frees the buffer through `_rjem_sdallocx` (GOT 0x64df4a0). Its unwind path drops the rest through 0x5bd4dc0.
- Its two direct callers are 0x5bd029e and 0x5bd0355 inside 0x5bcf8c0..0x5bd038c (2,764 B, not registered).

## Inference

The fields match `alloy_genesis::GenesisAccount` (2.1.1): `code: Option<Bytes>` and `storage: Option<BTreeMap<B256, B256>>`.
A key of 20 bytes (`Address`) gives 176-byte elements (the negative control in the harness, stride 0xb0); a 32-byte
drop-free key gives the observed 184 bytes. The harness uses `B256`; the drop code depends only on layout, so any
32-byte, 8-or-less aligned key without drop glue would compile to the same body, and the key type in the node is
not proven. The first-party or reth code that builds this Vec is not identified.

## Implementation and comparison

[harness](harness) drains a `Vec<(B256, GenesisAccount)>` and, as a control, a `Vec<(Address, GenesisAccount)>` with
an early break, so both IntoIter drops are emitted (rustc 1.95.0, ThinLTO, 4 codegen units, overflow checks, jemalloc;
Cargo.lock of RE-002-node115-alloy-trie-genesis, alloy-genesis 2.1.1, alloy-primitives 1.7.3). [build.sh](build.sh)
builds it into a new directory. [census.py](census.py) (copied from RE-002-i11389-p20-hardfork-name) takes the
same-name, same-length bodies from two fresh builds, requires exactly one relocation-qualified fit per target (the
Address control is the one rejected same-length body), writes [bodies.bin](bodies.bin), [records.json](records.json)
and research/byte-windows/dep-p20-genesis-intoiter.json, and without options recomputes every result from the
committed files.

| Target | Bytes | Raw-equal | Function | Window |
| --- | ---: | ---: | --- | --- |
| 0x5bd5080 | 274 | 247 | `<vec::IntoIter<(B256, GenesisAccount)> as Drop>::drop` | new: node115-i11389-p20-genesis-intoiter-5bd5080 |
| 0x5bd4dc0 | 107 | 93 | `drop_in_place::<(B256, GenesisAccount)>` | already registered: node115-p08-small-drops-5bd4dc0 |

The other bytes are relocation fields. In 0x5bd5080 they resolve to 0x5bd2ab0 (BTreeMap drop, twice), 0x5bd4dc0,
`_rjem_sdallocx`, `panic_in_cleanup` and `_Unwind_Resume`, the same symbols the compiled body names.

## Unknowns

The key type (B256 or another 32-byte value) and the caller 0x5bcf8c0. alloy-genesis 2.1.1 is MIT OR Apache-2.0; the
compiled body is alloc/core code (MIT OR Apache-2.0) instantiated for it; no crate source is copied here.
