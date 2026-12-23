# RE-001 #3915 · serde VecVisitor<DelayedAction> visit_seq over rmp_serde bin bytes (0x58cef40)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

0x58cef40 (416 B FDE, no window before this packet, shape bd30e1a344 unique in the part lists) is serde
`VecVisitor<T>::visit_seq` over `serde::de::value::SeqDeserializer<Copied<slice::Iter<u8>>,
rmp_serde::decode::Error>`, the sibling of 0x58d0620
([RE-001-node115-rmp-ipv4-vec-visitor-58d0620](../RE-001-node115-rmp-ipv4-vec-visitor-58d0620)).
rmp-serde 1.3.0 hands a msgpack bin payload to a visitor that reads a sequence; each `u8` element goes to
`T::deserialize`, whose derived struct visitor rejects it with
`invalid_type(Unexpected::Unsigned(b), &visitor)`, so the element loop folds to the first error.

Observations that identify T (bytes checked by record.py):

- The `dyn Expected` vtable 0x649a958 (drop none, size 0, align 1) has `expecting()` at 0x4d9c800,
  which writes the 20 bytes `struct DelayedAction` (that function is already registered as
  `node115-fp-dbg-w1-action-wire-4d9c800`).
- Size hint `min(len, 0xc7c)` = 1 MiB / 0x148, and the element stride is 0x148.
- The cleanup calls `drop_in_place::<Vec<T>>` 0x59579b0 (registered as `node115-vecdrop-variant-59579b0`,
  element 0x148 B, element drop at +0x10 with its own landing pad) and then `panic_in_cleanup`.

Published-crate code (serde_core 1.0.229 VecVisitor monomorphised for a node type):
`dependency: vendored-crates`, component `foundation`, as for 0x58d0620.

## Evidence

Change types: non-ui

[probe/](probe) is the 0x58d0620 probe (same Cargo.lock, rmp-serde 1.3.0) plus one reader
`rmp_da: &[u8] -> Result<Vec<DelayedAction>, rmp_serde::decode::Error>`, with crate `l` at 3 codegen
units, ThinLTO. **DelayedAction in the probe is a layout stand-in**, not the node definition: it has
the node name (for the expecting string), size 0x148, 16 leading bytes without drop glue and an element
drop at +0x10 that may unwind (a recursive `Action` through `Box`). Its field names and payloads are not
claims about the node type. [record.py](record.py) builds it with `cargo rustc -p m -- -Csave-temps`
and compares the post-LTO `visit_seq` with the native FDE.

| Native | Bytes | Non-relocation equal | Relocations bound |
| --- | ---: | ---: | ---: |
| 0x58cef40 | 416 | 364 / 364 | 13 |

Relocation-qualified (not raw-equal: 375 of 416 raw bytes equal), newly registered as
`node115-dep-rmp-delayed-action-vec-visitor-58cef40`. Each field is bound to its expected destination:
`malloc` (GOT 0x64df480), `raw_vec::handle_error` (GOT 0x64df498), the visitor vtable 0x649a958
(contents above), `Unexpected as Display` (GOT 0x64dfed0 to 0x5c4f380), `&T as Display` 0x57a6f70, the
fmt template 0x44f07a (`invalid type: {}, expected {}`, bytes checked), `rmp_serde Error::custom`
0x4892290, `sdallocx` (GOT 0x64df4a0), the panic Location 0x649cef8 (decoded:
`z_vendor/serde_core/src/de/value.rs:1096:17`), `panic_const_add_overflow` (GOT 0x64df520), the Vec
drop 0x59579b0, `_Unwind_Resume` and `panic_in_cleanup` (GOT 0x64df4c0). An opcode mutation is rejected
and a destination mutation is detected. All numbers are in [offline.log](offline.log).

Controls (all built and rejected, see compiled.json):

- 2 or 4 codegen units in crate `l`: other partitions, no 416 B body qualifies.
- A non-recursive `Action` (`Multi(Box<u64>)`, same size): the element drop becomes provably nounwind;
  the visitor changes and no body qualifies.
- `Action` recursive through `Vec` (0x148 kept with one word fewer): no body qualifies.
- During the search (scratch builds, not committed, so not evidence here): stand-ins whose element drop
  was a plain `String` came within 18 to 20 differing instructions (stack frame 0x1b8 against 0x2f8, no
  `panic_in_cleanup` call).

Inference: the node DelayedAction holds, at +0x10, a field whose drop LLVM cannot prove nounwind
(its action, consistent with a recursive action enum). Unknown: the real field types.

Reproduce: `python3 record.py --out <scratch dir>` (add `--write` to rewrite bodies.bin and
compiled.json). Test: `tests/test_rmp_delayed_action_vec_visitor_58cef40_115.py`.
