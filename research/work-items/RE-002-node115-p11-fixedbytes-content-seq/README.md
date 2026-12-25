# RE-002 · p11: alloy-primitives `FixedBytes<N>` `FixedVisitor::visit_seq` over serde `Content` sequences (N = 20, 131072, 48)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the captured node was never executed.

## Result

**3 windows, 3,984 bytes, equal to node #115 outside the recorded relocation fields** (raw-equal counts and every relocation
field are in [records.json](records.json) and [offline.log](offline.log)). None was registered before.

| #115 FDE | N | bytes | instance | only direct caller |
| --- | ---: | ---: | --- | --- |
| `0x2695800..0x2696209` | 20 (`Address`) | 2,569 | `FixedVisitor<20>::visit_seq::<&mut SeqDeserializer<serde_json::Error>>` | `0x1fd60f0` |
| `0x2696210..0x26964d7` | 131072 (blob size) | 711 | `FixedVisitor<131072>::visit_seq::<&mut SeqDeserializer<serde_json::Error>>` | `0x1fe5120` |
| `0x26936d0..0x2693990` | 48 (BLS key size) | 704 | `FixedVisitor<48>::visit_seq::<&mut SeqDeserializer<serde_json::Error>>` | `0x1fc80b0` |

`SeqDeserializer` is the private `serde::private::de::content::SeqDeserializer` of serde 1.0.229 (buffered `Content` values, as
used by untagged and internally tagged enums). The callers are serde `ContentDeserializer::deserialize_any` instances already
registered by RE-002-node115-thinlto-external-slots-link. Upstream code: tagged `dependency: vendored-crates`, component
`foundation`; not first-party credit. Which first-party types hold these fields is not determined here.

## Method

* [harness](harness) is the workspace of RE-002-i3929-serde-content-visitor-census (which already reproduced the 201-byte
  `SeqDeserializer::next_element_seed::<PhantomData<u8>>` 0x21eb950 called here) with one change: alloy-primitives 1.7.3
  (`std`, `serde`) added and `FixedBytes<20>`, `<32>`, `<8>`, `<48>`, `<131072>` appended to its `run_all!` type list.
  Rust 1.95.0, ThinLTO, `overflow-checks = true`, default codegen units, `CARGO_INCREMENTAL=0`, jemalloc.
* Observed in #115: N = 20 inlines `next_element_seed` for the first five elements (with `u8::deserialize` 0x21df970 out of
  line) and calls 0x21eb950 for the next fifteen; N = 48 and N = 131072 keep the loop (`cmp r15,0x30`; a 0x20000-byte stack
  probe and memset). The harness reproduces all three forms. An earlier probe with the wave3 census harness
  (RE-002-node115-thinlto-wave3-census `w3_revm41`) gave 1,391 bytes for N = 20 (all 21 elements through an out-of-line
  674-byte `next_element_seed`); not logged, not relied on.
* [verify.py](verify.py) (adapted from RE-002-node115-vendored-p16-fixedbytes-seq) builds the harness twice from clean with
  `-Clink-arg=-Wl,--emit-relocs`, requires identical bodies, selects each instance by its v0 name, requires every differing
  byte to lie in a PC32/PLT32/GOTPCREL field, resolves every field to its #115 destination (FDE start, PLT or GOT slot), checks
  that each target is called once from its recorded caller, and runs seven tamper controls.
* The relocation fields keep the displacements of the harness link; no field value was taken from #115.

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the relocation fields for all three; two clean builds identical.
* Inferred: N = 48 and N = 131072 suggest BLS public keys and EIP-4844 blobs read through an untagged or tagged enum; not checked.
* Not checked: LSDA contents (unwind is covered by the bulk unwind comparison), and which first-party types own the fields.
* The FixedVisitor<20> instance over `SeqDeserializer<rmp_serde::decode::Error>` is 2,782 bytes in the same build; it was not
  compared with #115 here.

No gate is changed.

## Reproduce

```sh
python3 -B research/work-items/RE-002-node115-p11-fixedbytes-content-seq/verify.py   # two clean builds, about 3 minutes
python3 tools/run_tests.py --only tests/test_node115_p11_fixedbytes_content_seq.py
```

The harness needs the crates of its Cargo.lock in the local cargo registry (`--offline --locked`). MIT licensed.
