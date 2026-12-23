# RE-001 #11389 · serde VecVisitor<(u64, V)> visit_seq over rmp_serde bin bytes (0x58c5ec0, 0x58c6ed0)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

0x58c5ec0 and 0x58c6ed0 (796 B FDEs each, no window before this packet, shape 1f3383b6ec, part list
vendored-crates-p20) are serde `VecVisitor<T>::visit_seq` over
`serde::de::value::SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>`, siblings of
0x58cef40 ([RE-001-node115-rmp-delayed-action-vec-visitor-58cef40](../RE-001-node115-rmp-delayed-action-vec-visitor-58cef40)).
rmp-serde 1.3.0 hands a msgpack bin payload to a visitor that reads a sequence. Each `u8` element goes
to `T::deserialize`; here T is a 2-tuple, and the `visit_u8` of the tuple visitor stays out of line and
returns `invalid_type(Unexpected::Unsigned(b), &visitor)`. Their only callers are rmp-serde
`any_inner` instances (0x48c1612 and 0x48c9d12, inside the registered windows node115-ser-w14-48c1160
and node115-ser-w14-48c9860).

## Observations (checked by record.py against the #115 bytes)

- Element stride 0x68, size hint `min(len, 0x2762)` = 1 MiB / 0x68.
- The element call goes to the out-of-line `visit_u8` 0x5898230 (0x58c5ec0) or 0x589e730 (0x58c6ed0).
  Each loads a zero-sized `dyn Expected` vtable (0x64b3c90 or 0x64b3c50) whose `expecting()` is
  0x5941c90, which writes the 17 bytes `a tuple of size 2`, and returns the Err niche
  0x8000000000000001 in the word at +8 of the result.
- On the error path of the element loop each element is dropped with `drop_in_place` 0x5b0d830 at
  element +8. That function reads two 32-byte enums at +0 and +0x20, each either a capacity-niche buffer
  of 96-byte elements (dealloc only) or, when the first word is `i64::MIN`, a BTreeMap drained with
  `IntoIter::dying_next` 0x51dda90.
- The landing pads call 0x5946e00 (drop of the element being built) and then the `Vec` drop: 0x594c3e0
  for 0x58c5ec0, 0x594a190 for 0x58c6ed0.
- The two bodies differ only in relocation fields: the `visit_u8` callee, the `RawVec::grow_one` GOT slot
  (0x64e5110 or 0x64e5120, both resolving to 0x43bc210) and the `Vec` drop.

Inference: T is `(u64, V)` with V of 0x60 bytes: two fields of an enum whose first variant is a
VecDeque of 96-byte elements without drop glue (the capacity niche needs a 32-byte first variant) and
whose second is a BTreeMap without element drop glue, plus 32 bytes without drop glue. The two sites are
two distinct node types with the same layout. Unknown: the real type names and fields in the node, and
who owns them (the readers are generic rmp-serde code; component `foundation`,
`dependency: vendored-crates`, as for 0x58cef40).

## Evidence

Change types: non-ui

[probe/](probe) is the 0x58cef40 probe (same Cargo.lock: serde 1.0.229, rmp-serde 1.3.0, serde_json
1.0.154) plus module `pair` with the stand-ins `X` and `V`, the reader
`rmp_pairs: &[u8] -> Result<Vec<(u64, V)>, rmp_serde::decode::Error>` and two standalone readers of V
(`rmp_v`, `rmp_vmap`), with crate `l` at 5 codegen units, ThinLTO. **X and V are layout stand-ins**,
not the node definitions: only their layout, the tuple `expecting()` text and the drop shape are claims.
[record.py](record.py) builds the probe with `cargo rustc -p m -- -Csave-temps` and compares the post-LTO
`visit_seq` with each native FDE.

| Native | Bytes | Non-relocation equal | Relocations bound |
| --- | ---: | ---: | ---: |
| 0x58c5ec0 | 796 | 728 / 728 | 17 |
| 0x58c6ed0 | 796 | 728 / 728 | 17 |

Relocation-qualified (not raw-equal: 744 of 796 raw bytes equal), newly registered as
`node115-dep-rmp-pair-vec-visitor-58c5ec0` and `node115-dep-rmp-pair-vec-visitor-58c6ed0` in
[research/byte-windows/dep-p06-rmp-pair-vec-visitor.json](../../byte-windows/dep-p06-rmp-pair-vec-visitor.json).
Both windows use the same compiled body; 0x58c6ed0 is bound to its own callees listed above. Each field
is bound to its expected destination: `malloc` (GOT 0x64df480), `raw_vec::handle_error` (GOT 0x64df498),
`visit_u8` (vtable and expecting string above), `RawVec::grow_one` (GOT), the V drop 0x5b0d830, `sdallocx`
(GOT 0x64df4a0), the panic Location 0x649cef8 (decoded: `z_vendor/serde_core/src/de/value.rs:1096:17`),
`panic_const_add_overflow` (GOT 0x64df520), the element drop 0x5946e00, `panic_in_cleanup` (GOT
0x64df4c0), `_Unwind_Resume` and the Vec drop. An opcode mutation is rejected and a destination mutation
is detected. All numbers are in [offline.log](offline.log).

Controls (all built, see compiled.json):

- 3, 4 and 8 codegen units in crate `l`: no 796 B body qualifies. 6 units also qualifies (recorded, not a
  negative).
- X and V at the crate root instead of module `pair`: a 796 B body is built but does not qualify.
- `Vec` instead of `VecDeque` in X: tagged layout, the Err check becomes `cmp rax, 2`; nothing qualifies.
- Without the standalone readers of V: nothing qualifies.

Search notes (scratch builds, not committed, so not evidence here): with V at the crate root the closest
bodies were 780 B. The remaining difference was that `drop_in_place::<V>` was inlined into the tuple
drop, which stayed out of line, while #115 inlines the tuple drop and calls `drop_in_place::<V>` 0x5b0d830.

Reproduce: `python3 record.py --out <scratch dir>` (add `--write` to rewrite bodies.bin and
compiled.json). Test: `tests/test_rmp_pair_vec_visitor_58c5ec0_115.py`.
