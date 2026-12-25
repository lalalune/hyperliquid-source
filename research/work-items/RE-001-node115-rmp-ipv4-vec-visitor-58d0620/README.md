# RE-001 #3915 · serde VecVisitor<Ipv4Addr> visit_seq over rmp_serde bin bytes (0x58d0620)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

0x58d0620 (496 B FDE, part list cluster C10057, no window) is serde's
`VecVisitor<Ipv4Addr>::visit_seq` over `serde::de::value::SeqDeserializer<Copied<slice::Iter<u8>>,
rmp_serde::decode::Error>`: rmp-serde 1.3.0 (decode.rs, `Marker::Bin*` arm) hands a msgpack bin payload
to a visitor that does not take bytes as a sequence of `u8`. Every element then fails through
`Visitor::visit_u8` of `FromStrVisitor<Ipv4Addr>` (0x5897390, registered as `node115-alt-decode2-5897390`).
Published-crate code: `dependency: vendored-crates`, component `foundation`.

## Evidence

Change types: non-ui

[probe/](probe) extends the cargo workspace of
[RE-001-node115-serde-ipv4-vec-visitors-58c8060](../RE-001-node115-serde-ipv4-vec-visitors-58c8060) with
rmp-serde 1.3.0 / rmp 0.8.14 (versions.tsv: rmp-serde 1.3.0) and three msgpack readers in crate `l`:
`Vec<Ipv4Addr>`, `(Ipv4Addr, Ipv4Addr)` and `[Ipv4Addr; 2]`. Crate `l` at 4 codegen units, ThinLTO.
[record.py](record.py) builds it with `cargo rustc -p m -- -Csave-temps` and compares the post-LTO
`visit_seq` with the native FDE.

| Native | Bytes | Non-relocation equal | Relocations bound |
| --- | ---: | ---: | ---: |
| 0x58d0620 | 496 | 456 / 456 | 10 |

Relocation-qualified (not raw-equal), newly registered as `node115-dep-rmp-ipv4-vec-visitor-58d0620`.
Each field is bound to its expected destination: `malloc` (GOT 0x64df480), the `IPv4 address` string at
0x91b2f0 (bytes checked), `visit_u8` 0x5897390, `RawVec::grow_one` (GOT 0x64e6130 to 0x5962cb0),
`_rjem_sdallocx` (GOT 0x64df4a0, twice), the panic `Location` 0x649cef8 (decoded:
`z_vendor/serde_core/src/de/value.rs:1096:17`, the `self.count += 1` of `SeqDeserializer::next_element_seed`
in serde_core 1.0.229), `panic_const_add_overflow` (GOT 0x64df520), `raw_vec::handle_error`
(GOT 0x64df498) and `_Unwind_Resume`. An opcode mutation is rejected and a destination mutation is detected.
The body hash is the part lists' shape id, unique there. All numbers are in [offline.log](offline.log).

Build findings (from the controls, all rejected, see compiled.json):

- `visit_u8` stays a call only when it has the extra users `rmp_pair` and `rmp_arr`; without them it is
  inlined and the visitor calls `visit_u64` (495 / 502 B).
- 3 or 5 codegen units in crate `l` give 469..510 B bodies. A probe that also read `Vec<String>` lost the
  match at 4 units (orderbook-p03 notes): the match depends on the partition, which the probe imitates.

Unknowns: the owning first-party crate and type, and the sibling visitors of the same family
(0x58cef40 with 0x148-byte elements, 0x58d5d40 with 24-byte elements) are not matched.

Reproduce: `python3 record.py --out <scratch dir>` (add `--write` to rewrite bodies.bin and
compiled.json). Test: `tests/test_rmp_ipv4_vec_visitor_58d0620_115.py`.
