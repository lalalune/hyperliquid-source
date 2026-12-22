# RE-001 #3915 · serde VecVisitor<MarginTierSerde> visit_seq over rmp_serde bin bytes (0x58d5d40)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

0x58d5d40 (687 B FDE, no window before this packet, shape 015abf5248 unique in the part lists) is serde
`VecVisitor<T>::visit_seq` over `serde::de::value::SeqDeserializer<Copied<slice::Iter<u8>>,
rmp_serde::decode::Error>`, a sibling of 0x58d0620
([RE-001-node115-rmp-ipv4-vec-visitor-58d0620](../RE-001-node115-rmp-ipv4-vec-visitor-58d0620)) and 0x58cef40
([RE-001-node115-rmp-delayed-action-vec-visitor-58cef40](../RE-001-node115-rmp-delayed-action-vec-visitor-58cef40)).
rmp-serde 1.3.0 hands a msgpack bin payload to a visitor that reads a sequence; each `u8` element goes to
`T::deserialize`, whose derived struct visitor rejects it with `invalid_type(Unexpected::Unsigned(b), &visitor)`.

Observations that identify T (bytes checked by record.py):

- The `dyn Expected` vtable 0x649ad98 (drop none, size 0, align 1) has `expecting()` at 0x4d9c6d0, which
  writes the 22 bytes `struct MarginTierSerde`.
- Size hint `min(len, 0xaaaa)` = 1 MiB / 24, element stride 24, align 8 (`malloc`, `sdallocx` with flags 0).
- No element drop glue: the error and unwind paths free only the buffer.
- `Option<T>` uses a niche: the loop stops when the byte at element +0x10 is 0.

All of this fits `MarginTierSerde { lower_bound: u64, max_leverage: NonZeroU8, maintenance_deduction: u64 }` as
reconstructed in [src/node115-risk-margin-table-serde](../../../src/node115-risk-margin-table-serde) (Rust places
the NonZeroU8 last, at +0x10). The probe uses that definition (with the same `Cell<u64>` wrappers).

Published-crate code (serde_core 1.0.229 VecVisitor monomorphised for a node type; owners.tsv: lead
`crate:serde_core`): `dependency: vendored-crates`, component `foundation`, as for 0x58d0620 and 0x58cef40.

## Evidence

Change types: non-ui

[probe/](probe) is the 0x58cef40 probe (same Cargo.lock, rmp-serde 1.3.0) plus one reader
`rmp_mt: &[u8] -> Result<Vec<MarginTierSerde>, rmp_serde::decode::Error>`, with crate `l` at 5 codegen
units, ThinLTO. [record.py](record.py) builds it with `cargo rustc -p m -- -Csave-temps` and compares the
post-LTO `visit_seq` with the native FDE.

| Native | Bytes | Non-relocation equal | Relocations bound |
| --- | ---: | ---: | ---: |
| 0x58d5d40 | 687 | 635 / 635 | 13 |

Relocation-qualified (not raw-equal: 645 of 687 raw bytes equal), newly registered as
`node115-dep-rmp-margin-tier-vec-visitor-58d5d40`. Each field is bound to its expected destination:
`malloc` (GOT 0x64df480), `raw_vec::handle_error` (GOT 0x64df498), the visitor vtable 0x649ad98 (contents
above), `Unexpected as Display` (GOT 0x64dfed0 to 0x5c4f380), `&T as Display` 0x57a6f70, the fmt template
0x44f07a, `rmp_serde Error::custom` 0x4892290, `RawVec::grow_one` (GOT 0x64e6078 to 0x43bbf00), `sdallocx`
(GOT 0x64df4a0, twice), the panic Location 0x649cef8 (`serde_core/src/de/value.rs:1096:17`),
`panic_const_add_overflow` (GOT 0x64df520) and `_Unwind_Resume`. An opcode mutation is rejected and a
destination mutation is detected. All numbers are in [offline.log](offline.log).

Controls (all built and rejected, see compiled.json):

- 4 or 6 codegen units in crate `l`: other partitions, no 687 B body qualifies.
- Reader `rmp_da` removed: other partition, no body qualifies.
- `max_leverage: u8` instead of `NonZeroU8`: no body qualifies (the Option tag is no longer the niche).

During the search (scratch builds, not committed, so not evidence here): at 1, 2 and 3 units the instance kept
the SeqDeserializer state in memory (732 B at 3 units) instead of in registers.

Inference: the node row type deserialized here is MarginTierSerde with a NonZeroU8 at +0x10 and two 8-byte
fields without drop glue. Unknown: whether the node wraps the u64 fields in Cell (it does not change this body).

Reproduce: `python3 record.py --out <scratch dir>` (add `--write` to rewrite bodies.bin and compiled.json).
Test: `tests/test_rmp_margin_tier_vec_visitor_58d5d40_115.py`.
