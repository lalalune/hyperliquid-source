# RE-002 · p11: serde_json `serialize_entry::<str, Vec<Option<H160>>>` of the compact ConsensusStatus `next_proposers` field (0x259f8c0)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the captured node was never executed.

## Result

**1 window, 889 bytes, equal to node #115 outside the recorded relocation fields** (raw-equal count and every relocation field
are in [records.json](records.json) and [offline.log](offline.log)). It was not registered before.

| #115 FDE | bytes | instance | direct caller |
| --- | ---: | --- | --- |
| `0x259f8c0..0x259fc39` | 889 | `<serde_json::ser::Compound<&mut Vec<u8>, CompactFormatter> as SerializeMap>::serialize_entry::<str, Vec<Option<primitive_types::H160>>>` | `0x2e46ab0` (serde_json `serialize_field` thunk, tail jmp), itself called from the ConsensusStatus writer `0x2e13c40` with key `next_proposers` |

The body writes the separator, the quoted key through `format_escaped_str_contents` 0x25bf330 and the colon, then a JSON
array: 21-byte `Option<H160>` elements, `null` for `None` and impl-serde 0.4.0 `serialize_raw` 0x26310e0 (42-byte buffer, 20
bytes) for `Some`, testing its result after each call. Upstream code: tagged `dependency: vendored-crates`, component
`foundation`; not first-party credit. The thunk and the ConsensusStatus writer are registered by other packets.

## Method

* [harness](harness) is the harness of [RE-002-node115-p11-evm-raw-tx-data-entry](../RE-002-node115-p11-evm-raw-tx-data-entry/)
  (wave17 census workspace, serde_json `raw_value`) with a module `p11cs`: five structs holding a `Vec<Option<H160>>` field
  (primitive-types 0.12.2), each written with `serde_json::to_vec`, and `codegen-units = 64` for the lib crate.
* Exploratory builds (not logged, not relied on): with two callers at 16 units the entry was 884 bytes: the same code without the
  two result tests after `serialize_raw` (in one codegen unit LLVM proves the call cannot fail); with two callers at 32, 64 or 256
  units, or five callers at 16 or 32 units, the entry was inlined into its callers.
* [verify.py](verify.py) (adapted from RE-002-node115-vendored-p16-fixedbytes-seq) builds the harness twice from clean with
  `-Clink-arg=-Wl,--emit-relocs`, requires identical bodies, selects the instance by its v0 name, requires every differing byte
  to lie in a PC32/PLT32/GOTPCREL field, resolves every field to its #115 destination, checks the direct jump from the thunk,
  and runs seven tamper controls.
* The relocation fields keep the displacements of the harness link; no field value was taken from #115.

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the relocation fields; two clean builds identical.
* Inferred: element type `Option<H160>` from the 21-byte stride, the `null` literal and the 20-byte `serialize_raw` call;
  primitive-types `H160` is one type with that serializer (a first-party newtype over `[u8; 20]` using impl-serde would compile
  the same). The key comes from the thunk string `next_proposers`.
* Not checked: LSDA contents (unwind is covered by the bulk unwind comparison); the real codegen-unit layout of the consensus crate.

No gate is changed.

## Reproduce

```sh
python3 -B research/work-items/RE-002-node115-p11-next-proposers-entry/verify.py   # two clean builds, about 6 minutes
python3 tools/run_tests.py --only tests/test_node115_p11_next_proposers_entry.py
```

The harness needs the crates of its Cargo.lock in the local cargo registry (`--offline --locked`). MIT licensed.
